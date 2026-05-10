"""
fix_generator.py — Generates and validates security fixes using the Foundry agent.

Takes security findings from a scan, sends each affected file to the LLM
with its findings to produce a complete corrected file, then validates
fixes by re-scanning the corrected files.

Flow:
  1. Group findings by file path
  2. For each file, send original content + findings to the agent
  3. Parse response as the complete corrected file
  4. Validate by re-scanning the fixed files
  5. Return only validated fixes
"""

from __future__ import annotations

import logging
from collections import defaultdict
from pathlib import Path
from typing import Optional

from azure.ai.projects import AIProjectClient
from azure.identity import DefaultAzureCredential

from .config import AgentConfig
from .models import (
    FileContent,
    FindingSummary,
    FixResult,
    ScanRequest,
    ValidationReport,
)

logger = logging.getLogger(__name__)

# Path to the fix generation prompt
_FIX_PROMPT_PATH = Path(__file__).resolve().parent.parent / "prompts" / "fix_generation.txt"

# Maximum files to fix in a single run (LLM cost cap)
MAX_FIX_FILES = 10


class FixGenerator:
    """
    Generates code fixes for security findings using the Foundry agent.

    Groups findings by file, sends each file with its findings to the
    LLM for a complete corrected version, and optionally validates
    fixes by re-scanning.
    """

    def __init__(self, config: AgentConfig):
        self.config = config
        self._client: Optional[AIProjectClient] = None
        self._fix_prompt: Optional[str] = None

    @property
    def client(self) -> AIProjectClient:
        """Lazy-initialise the Azure AI Project client."""
        if self._client is None:
            credential = DefaultAzureCredential()
            self._client = AIProjectClient(
                endpoint=self.config.azure_ai_project_endpoint,
                credential=credential,
                allow_preview=True,
            )
        return self._client

    @property
    def fix_prompt(self) -> str:
        """Load the fix generation system prompt."""
        if self._fix_prompt is None:
            self._fix_prompt = _FIX_PROMPT_PATH.read_text(encoding="utf-8")
        return self._fix_prompt

    async def generate_fixes(
        self,
        findings: list[FindingSummary],
        files: list[FileContent],
    ) -> list[FixResult]:
        """
        Generate code fixes for the given findings.

        Groups findings by file, sends each affected file with its
        findings to the Foundry agent, and returns the corrected files.

        Args:
            findings: Security findings from the scan.
            files: Original file contents from the scan request.

        Returns:
            List of FixResult objects, one per affected file.
        """
        # Group findings by file path
        findings_by_file: dict[str, list[FindingSummary]] = defaultdict(list)
        for finding in findings:
            if finding.file_path and finding.fix:
                findings_by_file[finding.file_path].append(finding)

        if not findings_by_file:
            logger.info("No fixable findings — skipping fix generation")
            return []

        # Build a lookup of original file contents
        file_content_map = {f.path: f.content for f in files}

        # Limit the number of files to fix
        file_paths = list(findings_by_file.keys())[:MAX_FIX_FILES]
        if len(findings_by_file) > MAX_FIX_FILES:
            logger.warning(
                "Limiting fix generation to %d files (of %d affected)",
                MAX_FIX_FILES,
                len(findings_by_file),
            )

        results: list[FixResult] = []
        for file_path in file_paths:
            file_findings = findings_by_file[file_path]
            original_content = file_content_map.get(file_path)

            if original_content is None:
                logger.warning("File not found in scan request: %s", file_path)
                continue

            try:
                fixed_content = await self._generate_fix_for_file(
                    file_path=file_path,
                    original_content=original_content,
                    findings=file_findings,
                )

                # Skip if the LLM returned the file unchanged
                if fixed_content.strip() == original_content.strip():
                    logger.info("No changes generated for %s — skipping", file_path)
                    continue

                finding_ids = [f.finding_id for f in file_findings]
                descriptions = [
                    f"{f.finding_id}: {f.title}" for f in file_findings
                ]

                results.append(FixResult(
                    path=file_path,
                    original_content=original_content,
                    fixed_content=fixed_content,
                    findings_addressed=finding_ids,
                    description="; ".join(descriptions),
                ))
                logger.info(
                    "Generated fix for %s addressing %s",
                    file_path,
                    ", ".join(finding_ids),
                )

            except Exception as e:
                logger.error("Failed to generate fix for %s: %s", file_path, str(e))

        logger.info("Generated %d fix(es) for %d file(s)", len(results), len(file_paths))
        return results

    async def validate_fixes(
        self,
        fix_results: list[FixResult],
        original_request: ScanRequest,
        original_findings: list[FindingSummary],
    ) -> ValidationReport:
        """
        Validate fixes by re-scanning the fixed files.

        Replaces original file contents with fixed versions, runs
        the security scanner, and checks whether the original
        findings have been resolved.

        Args:
            fix_results: Generated fixes to validate.
            original_request: The original scan request.
            original_findings: Findings from the original scan.

        Returns:
            ValidationReport with resolved/persisting/new finding details.
        """
        # Lazy import to avoid circular dependency
        from .security_scanner import SecurityScanner

        # Build modified file list — replace fixed files, keep others
        fixed_paths = {fr.path for fr in fix_results}
        fixed_content_map = {fr.path: fr.fixed_content for fr in fix_results}

        modified_files = []
        for f in original_request.files:
            if f.path in fixed_paths:
                modified_files.append(FileContent(
                    path=f.path,
                    content=fixed_content_map[f.path],
                    size_bytes=len(fixed_content_map[f.path].encode("utf-8")),
                ))
            else:
                modified_files.append(f)

        # Run a validation scan on the modified files
        validation_request = ScanRequest(
            scan_id=f"{original_request.scan_id}-validation",
            repository_name=original_request.repository_name,
            files=modified_files,
            exclude_patterns=original_request.exclude_patterns,
        )

        logger.info(
            "Running validation scan on %d files (%d modified)",
            len(modified_files),
            len(fixed_paths),
        )

        scanner = SecurityScanner(self.config)
        validation_response = await scanner.scan(validation_request)

        # Compare findings: which original ones are resolved?
        original_ids = {f.finding_id for f in original_findings}
        # Match by title+file since finding IDs may differ between scans
        original_signatures = {
            (f.title.lower(), f.file_path): f.finding_id
            for f in original_findings
        }
        new_scan_signatures = {
            (f.title.lower(), f.file_path)
            for f in validation_response.findings
        }

        resolved: list[str] = []
        persisting: list[str] = []
        for sig, finding_id in original_signatures.items():
            if sig in new_scan_signatures:
                persisting.append(finding_id)
            else:
                resolved.append(finding_id)

        # Detect genuinely new findings (not in original)
        new_findings: list[FindingSummary] = []
        for finding in validation_response.findings:
            sig = (finding.title.lower(), finding.file_path)
            if sig not in original_signatures:
                new_findings.append(finding)

        # Mark each fix result as validated or not
        resolved_set = set(resolved)
        new_finding_files = {f.file_path for f in new_findings}
        files_passed = 0

        for fix_result in fix_results:
            addressed = set(fix_result.findings_addressed)
            all_resolved = addressed.issubset(resolved_set)
            no_regressions = fix_result.path not in new_finding_files
            fix_result.validated = all_resolved and no_regressions
            if fix_result.validated:
                files_passed += 1

        report = ValidationReport(
            resolved_findings=resolved,
            persisting_findings=persisting,
            new_findings=new_findings,
            files_validated=len(fix_results),
            files_passed=files_passed,
        )

        logger.info(
            "Validation complete: %d resolved, %d persisting, %d new, %d/%d files passed",
            len(resolved),
            len(persisting),
            len(new_findings),
            files_passed,
            len(fix_results),
        )

        return report

    async def _generate_fix_for_file(
        self,
        file_path: str,
        original_content: str,
        findings: list[FindingSummary],
    ) -> str:
        """
        Generate a fixed version of a single file.

        Sends the original file content and all findings for that file
        to the Foundry agent with the fix generation prompt, and
        returns the complete corrected file content.
        """
        # Build the user message with file content and findings
        parts = [
            f"# Fix request for `{file_path}`\n",
            "Apply the security fixes described below to this file. "
            "Output ONLY the complete corrected file — no markdown, no explanation.\n",
            "## Findings to fix\n",
        ]

        for finding in findings:
            parts.append(f"### {finding.finding_id}: {finding.title}")
            parts.append(f"- **Severity**: {finding.severity.value}")
            parts.append(f"- **CWE**: {finding.cwe_id}")
            if finding.line_number:
                parts.append(f"- **Line**: {finding.line_number}")
            parts.append(f"- **What's wrong**: {finding.description}")
            if finding.fix:
                parts.append(f"- **Suggested fix**: {finding.fix}")
            parts.append("")

        ext = file_path.rsplit(".", 1)[-1] if "." in file_path else ""
        lang_hint = {
            "py": "python", "js": "javascript", "ts": "typescript",
            "tsx": "tsx", "jsx": "jsx", "cs": "csharp", "java": "java",
            "go": "go", "rs": "rust", "sh": "bash",
        }.get(ext, "")

        parts.append(f"## Original file content\n")
        parts.append(f"```{lang_hint}")
        parts.append(original_content)
        parts.append("```")

        user_message = "\n".join(parts)

        # Call the agent with the fix prompt as system context
        response_text = await self._call_agent(user_message)

        # Strip markdown fences if the LLM wrapped the output
        cleaned = self._strip_code_fences(response_text)

        return cleaned

    async def _call_agent(self, user_message: str) -> str:
        """
        Call the Foundry agent with the fix generation prompt.

        Uses the same pattern as SecurityScanner._run_agent() but
        prepends the fix generation system prompt.
        """
        # Prepend the fix system prompt to the user message
        full_message = f"{self.fix_prompt}\n\n---\n\n{user_message}"

        openai_client = self.client.get_openai_client(
            agent_name=self.config.agent_name,
        )

        response = openai_client.responses.create(
            model=self.config.model_deployment_name,
            input=full_message,
            max_output_tokens=16384,
        )

        result = ""
        for item in response.output:
            if item.type == "message":
                for content_part in item.content:
                    if content_part.type == "output_text":
                        result += content_part.text

        if not result:
            raise RuntimeError("No text response from agent for fix generation")

        return result

    @staticmethod
    def _strip_code_fences(text: str) -> str:
        """Remove markdown code fences from the LLM response if present."""
        stripped = text.strip()
        # Check for ```language\n...\n```
        if stripped.startswith("```"):
            # Remove opening fence (```python, ```js, etc.)
            first_newline = stripped.index("\n") if "\n" in stripped else len(stripped)
            stripped = stripped[first_newline + 1:]
        if stripped.endswith("```"):
            stripped = stripped[:-3]
        return stripped.strip()
