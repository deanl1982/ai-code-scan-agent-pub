"""
security_scanner.py — Core scanning logic using the Foundry Agent Service.

The agent runs natively inside Azure AI Foundry. This module orchestrates
scans by sending code to the named agent via the OpenAI Responses API
and parsing the structured security audit reports.

Flow:
  1. Filter and chunk files
  2. Build a user message with file contents
  3. Call the Foundry agent via get_openai_client(agent_name=...) + responses.create()
  4. Parse findings from the structured report
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Optional

from azure.ai.projects import AIProjectClient
from azure.identity import DefaultAzureCredential

from .config import AgentConfig
from .models import (
    FileContent,
    FindingSummary,
    ScanRequest,
    ScanResponse,
    ScanStatus,
    Severity,
    SeverityCounts,
)
from .prompt_loader import detect_frameworks, detect_languages, prepare_system_prompt

logger = logging.getLogger(__name__)

# Maximum number of characters to send in a single LLM request.
# GPT-5.1-Codex has a 200K token context window; we target ~150K tokens
# worth of content to leave room for the system prompt and response.
MAX_CONTENT_CHARS = 500_000


class SecurityScanner:
    """
    Security scanning engine using the Foundry Agent Service.

    Instead of calling the inference API directly, this creates threads
    and runs the pre-configured Foundry agent which has the security
    audit system prompt baked in as its instructions.
    """

    def __init__(self, config: AgentConfig):
        self.config = config
        self._client: Optional[AIProjectClient] = None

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

    async def scan(self, request: ScanRequest) -> ScanResponse:
        """
        Perform a security scan by sending files to the Foundry agent.

        Creates a thread, posts file contents as messages, runs the agent,
        and parses the structured response.
        """
        started_at = datetime.now(timezone.utc)
        logger.info(
            "Starting scan %s for repository '%s' (%d files)",
            request.scan_id,
            request.repository_name,
            len(request.files),
        )

        try:
            # Step 1: Filter files by size and exclude patterns
            filtered_files = self._filter_files(request.files, request.exclude_patterns)
            logger.info("Filtered to %d files (from %d)", len(filtered_files), len(request.files))

            # Step 2: Detect languages and frameworks
            file_dicts = [{"path": f.path, "content": f.content} for f in filtered_files]
            languages = detect_languages(file_dicts)
            frameworks = detect_frameworks(file_dicts)
            logger.info("Detected languages: %s, frameworks: %s", languages, frameworks)

            # Step 3: Chunk files if needed
            file_chunks = self._chunk_files(filtered_files)
            logger.info("Split into %d chunk(s) for processing", len(file_chunks))

            # Step 4: Run scan via the Foundry agent
            all_reports = []
            for i, chunk in enumerate(file_chunks):
                logger.info("Processing chunk %d/%d (%d files)", i + 1, len(file_chunks), len(chunk))
                user_message = self._build_user_message(
                    request, chunk, languages, frameworks, i + 1, len(file_chunks),
                )
                report = await self._run_agent(user_message)
                all_reports.append(report)

            # Step 5: Merge reports if multiple chunks
            if len(all_reports) == 1:
                final_report = all_reports[0]
            else:
                final_report = await self._merge_reports(all_reports, request)

            # Step 6: Parse findings
            findings = self._parse_findings(final_report)
            severity_counts = self._count_severities(findings)

            # Step 8: Determine gate result
            gate_passed = self._evaluate_gate(findings, self.config.severity_gate)

            # Step 9: Extract executive summary
            executive_summary = self._extract_executive_summary(final_report)

            completed_at = datetime.now(timezone.utc)
            duration = (completed_at - started_at).total_seconds()

            logger.info(
                "Scan %s completed in %.1fs — %d findings (%d critical, %d high)",
                request.scan_id,
                duration,
                severity_counts.total,
                severity_counts.critical,
                severity_counts.high,
            )

            return ScanResponse(
                scan_id=request.scan_id,
                status=ScanStatus.COMPLETED,
                started_at=started_at.isoformat(),
                completed_at=completed_at.isoformat(),
                duration_seconds=duration,
                report_markdown=final_report,
                severity_counts=severity_counts,
                findings=findings,
                gate_passed=gate_passed,
                gate_threshold=self.config.severity_gate,
                executive_summary=executive_summary,
            )

        except Exception as e:
            completed_at = datetime.now(timezone.utc)
            duration = (completed_at - started_at).total_seconds()
            logger.error("Scan %s failed after %.1fs: %s", request.scan_id, duration, str(e))

            return ScanResponse(
                scan_id=request.scan_id,
                status=ScanStatus.FAILED,
                started_at=started_at.isoformat(),
                completed_at=completed_at.isoformat(),
                duration_seconds=duration,
                error_message=str(e),
                gate_passed=False,
                gate_threshold=self.config.severity_gate,
            )

    def _filter_files(
        self,
        files: list[FileContent],
        exclude_patterns: list[str],
    ) -> list[FileContent]:
        """Filter files by size limit and exclude patterns."""
        import fnmatch

        max_bytes = self.config.max_file_size_kb * 1024
        filtered = []

        for f in files:
            size = f.size_bytes if f.size_bytes > 0 else len(f.content.encode("utf-8"))
            if size > max_bytes:
                logger.debug("Skipping %s (%.1f KB > %d KB limit)", f.path, size / 1024, self.config.max_file_size_kb)
                continue

            excluded = False
            for pattern in exclude_patterns:
                if fnmatch.fnmatch(f.path, pattern):
                    logger.debug("Skipping %s (matches exclude pattern '%s')", f.path, pattern)
                    excluded = True
                    break

            if not excluded:
                filtered.append(f)

        return filtered

    def _chunk_files(self, files: list[FileContent]) -> list[list[FileContent]]:
        """Split files into chunks that fit within the agent's context window."""
        chunks: list[list[FileContent]] = []
        current_chunk: list[FileContent] = []
        current_size = 0

        for f in files:
            file_size = len(f.content)
            if current_size + file_size > MAX_CONTENT_CHARS and current_chunk:
                chunks.append(current_chunk)
                current_chunk = []
                current_size = 0

            current_chunk.append(f)
            current_size += file_size

        if current_chunk:
            chunks.append(current_chunk)

        return chunks if chunks else [[]]

    def _build_user_message(
        self,
        request: ScanRequest,
        files: list[FileContent],
        languages: list[str],
        frameworks: list[str],
        chunk_num: int,
        total_chunks: int,
    ) -> str:
        """Build the user message containing file contents for the agent."""
        parts = []

        # Repository context
        parts.append(f"# Security Audit Request")
        parts.append(f"- **Repository**: {request.repository_name}")
        parts.append(f"- **Languages**: {', '.join(languages) if languages else 'auto-detect'}")
        if frameworks:
            parts.append(f"- **Frameworks**: {', '.join(frameworks)}")
        parts.append("")

        # Scan instructions
        if total_chunks == 1:
            parts.append(
                "Run the audit on the files below. "
                "You do NOT have file system access — output the COMPLETE security audit "
                "report as your response. Do NOT summarise. Do NOT say 'saved to file'. "
                "Include the FULL report with all sections: header table, executive summary, "
                "methodology, threat model, every individual finding (F-1, F-2, …) with "
                "severity/CWE/fix details, cross-reference matrices, positive observations, "
                "remediation plan, verification checklist, and caveats.\n\n"
                "IMPORTANT: After the full report, you MUST append a fenced JSON block "
                "labelled `<!-- STRUCTURED_FINDINGS` containing an array of finding objects. "
                "Each object must have these exact keys:\n"
                '  {"id": "F-1", "severity": "High", "title": "Short title", '
                '"cwe": "CWE-89", "owasp": "A03:2021 Injection", '
                '"file": "path/to/file.py", "line": 42, "cvss": 8.5, '
                '"description": "Plain English explanation of what is wrong", '
                '"attacker_scenario": "Concrete attacker scenario", '
                '"fix": "Specific code fix with code example (use \\n for newlines)", '
                '"effort": "Quick fix"}\n\n'
                "Example:\n"
                "```\n"
                "<!-- STRUCTURED_FINDINGS\n"
                '[{"id":"F-1","severity":"High","title":"SQL Injection","cwe":"CWE-89",'
                '"owasp":"A03:2021 Injection","file":"app.py","line":10,"cvss":8.5,'
                '"description":"User input is interpolated directly into a SQL query string using an f-string, allowing arbitrary SQL execution.",'
                "\"attacker_scenario\":\"An attacker submits a username like ' OR 1=1-- to dump the entire users table or modify data.\","
                '"fix":"Use parameterised queries:\\n\\nconn.execute(\\"SELECT * FROM users WHERE name = ?\\", (username,))",'
                '"effort":"Quick fix"},'
                '{"id":"F-2","severity":"High","title":"Hardcoded secret","cwe":"CWE-798",'
                '"owasp":"A07:2021 Identification and Authentication Failures","file":"config.py","line":3,"cvss":7.5,'
                '"description":"API key is hardcoded in plaintext in the source code.",'
                '"attacker_scenario":"Anyone with repo access can extract the API key and use it to access the external service.",'
                '"fix":"Move the secret to an environment variable or Azure Key Vault:\\n\\nAPI_KEY = os.environ[\\"API_KEY\\"]",'
                '"effort":"Quick fix"}]\n'
                "STRUCTURED_FINDINGS -->\n"
                "```\n\n"
                "This structured block is required for automated work item creation. "
                "Include ALL fields (description, attacker_scenario, fix, effort) for every finding. "
                "Do NOT omit it even if there are zero findings — output an empty array [] in that case."
            )
        else:
            parts.append(
                f"This is chunk {chunk_num} of {total_chunks} for repository "
                f"'{request.repository_name}'. Scan these files and report findings. "
                f"I will merge all chunk results into a final report."
            )

        parts.append("")
        parts.append(f"## Repository files ({len(files)} files in this chunk)")
        parts.append("")

        # Add each file with its content
        for f in files:
            # Determine the language hint for the code fence
            ext = f.path.rsplit(".", 1)[-1] if "." in f.path else ""
            lang_hint = {
                "py": "python", "js": "javascript", "ts": "typescript",
                "tsx": "tsx", "jsx": "jsx", "cs": "csharp", "java": "java",
                "go": "go", "rs": "rust", "sh": "bash", "yml": "yaml",
                "yaml": "yaml", "json": "json", "xml": "xml", "sql": "sql",
                "bicep": "bicep", "tf": "hcl",
            }.get(ext, "")

            parts.append(f"### `{f.path}`")
            parts.append(f"```{lang_hint}")
            parts.append(f.content)
            parts.append("```")
            parts.append("")

        return "\n".join(parts)

    # ------------------------------------------------------------------
    # Agent interaction — OpenAI Responses API via Foundry agent
    # ------------------------------------------------------------------

    async def _run_agent(self, user_message: str) -> str:
        """
        Send a message to the Foundry agent and return its response.

        Uses get_openai_client(agent_name=...) to get an OpenAI client
        scoped to the named agent, then calls responses.create().
        """
        logger.debug("Running agent (message: %d chars)", len(user_message))

        openai_client = self.client.get_openai_client(
            agent_name=self.config.agent_name,
        )

        response = openai_client.responses.create(
            model=self.config.model_deployment_name,
            input=user_message,
            max_output_tokens=16384,
        )

        # Extract text from the response output items
        result = ""
        for item in response.output:
            if item.type == "message":
                for content_part in item.content:
                    if content_part.type == "output_text":
                        result += content_part.text

        if not result:
            raise RuntimeError("No text response from agent")

        logger.debug("Agent response: %d chars", len(result))
        return result

    async def _merge_reports(
        self,
        reports: list[str],
        request: ScanRequest,
    ) -> str:
        """Merge multiple chunk reports via the agent."""
        merge_prompt = (
            f"You are merging {len(reports)} partial security audit reports for "
            f"repository '{request.repository_name}' into one final report. "
            "The repository was too large to scan in a single pass, so it was "
            "split into chunks.\n\n"
            "Instructions:\n"
            "1. Deduplicate findings that appear in multiple chunks\n"
            "2. Assign consistent finding IDs (F-1, F-2, ...) across the merged report\n"
            "3. Recalculate severity counts and percentages\n"
            "4. Produce a single unified executive summary\n"
            "5. Merge all cross-reference matrices\n"
            "6. Keep the full report format from your instructions\n"
            "7. Note in the methodology section that the repo was scanned in chunks\n\n"
        )
        for i, report in enumerate(reports):
            merge_prompt += f"## Chunk {i + 1} Report\n\n{report}\n\n---\n\n"

        return await self._run_agent(merge_prompt)

    def _parse_findings(self, report: str) -> list[FindingSummary]:
        """Parse individual findings from the markdown report.

        Tries structured JSON block first, then falls back to regex parsing.
        """
        # --- Attempt 1: Parse structured JSON block ---
        structured = self._parse_structured_json(report)
        if structured is not None:
            return structured

        # --- Attempt 2: Regex-based parsing ---
        findings = []

        # Pattern 1: Header-style findings — ## F-1: Title or ### F-1 — Title
        finding_pattern = re.compile(
            r'#{2,4}\s+(F-\d+)[.:\s—–-]+(.+?)(?:\n|$)',
            re.MULTILINE,
        )

        # Pattern 2: Bullet-style findings — - **F-1 (Severity)**: Title
        bullet_pattern = re.compile(
            r'-\s+\*\*(F-\d+)\s*(?:[(&]\s*(\w+)\s*[)&])?\*\*[:\s]+(.+?)(?:\n|$)',
            re.MULTILINE,
        )

        # Pattern 3: Combined ID — - **F-2 & F-3 (Severity)**: Title
        multi_id_pattern = re.compile(
            r'-\s+\*\*(F-\d+)\s*&\s*(F-\d+)\s*(?:\((\w+)\))?\*\*[:\s]+(.+?)(?:\n|$)',
            re.MULTILINE,
        )

        # Patterns for extracting metadata from each finding block
        severity_pattern = re.compile(r'\*\*Severity\*\*[:\s]*(\w+)', re.IGNORECASE)
        cvss_pattern = re.compile(r'CVSS[^:]*[:\s]*([\d.]+)', re.IGNORECASE)
        cwe_pattern = re.compile(r'(CWE-\d+)', re.IGNORECASE)
        owasp_pattern = re.compile(r'(A\d{2}:\d{4}[^\n]*)', re.IGNORECASE)
        file_pattern = re.compile(r'`([^\s`]+\.\w+)`')

        # Try header-style first
        matches = list(finding_pattern.finditer(report))

        if matches:
            for i, match in enumerate(matches):
                finding_id = match.group(1)
                title = match.group(2).strip()

                start = match.start()
                end = matches[i + 1].start() if i + 1 < len(matches) else len(report)
                block = report[start:end]

                severity_match = severity_pattern.search(block)
                severity_str = severity_match.group(1) if severity_match else "Medium"
                try:
                    severity = Severity(severity_str)
                except ValueError:
                    severity = Severity.MEDIUM

                cvss_match = cvss_pattern.search(block)
                cvss_score = float(cvss_match.group(1)) if cvss_match else 5.0

                cwe_match = cwe_pattern.search(block)
                cwe_id = cwe_match.group(1) if cwe_match else ""

                owasp_match = owasp_pattern.search(block)
                owasp_category = owasp_match.group(1) if owasp_match else ""

                file_match = file_pattern.search(block)
                file_path = file_match.group(1) if file_match else ""

                findings.append(FindingSummary(
                    finding_id=finding_id,
                    severity=severity,
                    cvss_score=min(max(cvss_score, 0.0), 10.0),
                    title=title,
                    cwe_id=cwe_id,
                    owasp_category=owasp_category,
                    file_path=file_path,
                ))
        else:
            # Fall back to bullet-style parsing
            # First handle combined IDs like "F-2 & F-3 (High)"
            seen_ids: set[str] = set()
            for match in multi_id_pattern.finditer(report):
                id1, id2 = match.group(1), match.group(2)
                severity_str = match.group(3) or "Medium"
                title = match.group(4).strip()

                try:
                    severity = Severity(severity_str)
                except ValueError:
                    severity = Severity.MEDIUM

                cwe_match = cwe_pattern.search(title)
                file_match = file_pattern.search(title)

                for fid in (id1, id2):
                    seen_ids.add(fid)
                    findings.append(FindingSummary(
                        finding_id=fid,
                        severity=severity,
                        cvss_score=5.0,
                        title=title,
                        cwe_id=cwe_match.group(1) if cwe_match else "",
                        file_path=file_match.group(1) if file_match else "",
                    ))

            # Then handle single-ID bullets
            for match in bullet_pattern.finditer(report):
                finding_id = match.group(1)
                if finding_id in seen_ids:
                    continue
                seen_ids.add(finding_id)
                severity_str = match.group(2) or "Medium"
                title = match.group(3).strip()

                try:
                    severity = Severity(severity_str)
                except ValueError:
                    severity = Severity.MEDIUM

                cwe_match = cwe_pattern.search(title)
                file_match = file_pattern.search(title)

                findings.append(FindingSummary(
                    finding_id=finding_id,
                    severity=severity,
                    cvss_score=5.0,
                    title=title,
                    cwe_id=cwe_match.group(1) if cwe_match else "",
                    file_path=file_match.group(1) if file_match else "",
                ))

        return findings

    def _parse_structured_json(self, report: str) -> list[FindingSummary] | None:
        """Try to extract findings from a <!-- STRUCTURED_FINDINGS ... --> JSON block."""
        import json as _json

        pattern = re.compile(
            r'<!--\s*STRUCTURED_FINDINGS\s*\n(.*?)\nSTRUCTURED_FINDINGS\s*-->',
            re.DOTALL,
        )
        match = pattern.search(report)
        if not match:
            return None

        try:
            items = _json.loads(match.group(1))
        except _json.JSONDecodeError:
            logger.warning("STRUCTURED_FINDINGS block found but JSON is invalid")
            return None

        if not isinstance(items, list):
            return None

        findings = []
        for item in items:
            if not isinstance(item, dict) or "id" not in item:
                continue
            severity_str = item.get("severity", "Medium")
            try:
                severity = Severity(severity_str)
            except ValueError:
                severity = Severity.MEDIUM

            findings.append(FindingSummary(
                finding_id=item["id"],
                severity=severity,
                cvss_score=min(max(float(item.get("cvss", 5.0)), 0.0), 10.0),
                title=item.get("title", ""),
                cwe_id=item.get("cwe", ""),
                owasp_category=item.get("owasp", ""),
                file_path=item.get("file", ""),
                line_number=item.get("line"),
                description=item.get("description", ""),
                attacker_scenario=item.get("attacker_scenario", ""),
                fix=item.get("fix", ""),
                effort=item.get("effort", ""),
            ))

        logger.info("Parsed %d findings from STRUCTURED_FINDINGS block", len(findings))
        return findings

    def _count_severities(self, findings: list[FindingSummary]) -> SeverityCounts:
        """Count findings by severity level."""
        counts = SeverityCounts()
        for f in findings:
            if f.severity == Severity.CRITICAL:
                counts.critical += 1
            elif f.severity == Severity.HIGH:
                counts.high += 1
            elif f.severity == Severity.MEDIUM:
                counts.medium += 1
            elif f.severity == Severity.LOW:
                counts.low += 1
        counts.total = counts.critical + counts.high + counts.medium + counts.low
        return counts

    def _evaluate_gate(self, findings: list[FindingSummary], threshold: str) -> bool:
        """Evaluate whether the scan passes the severity gate."""
        severity_order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
        }

        try:
            threshold_level = severity_order[Severity(threshold)]
        except (ValueError, KeyError):
            threshold_level = severity_order[Severity.HIGH]  # Default to High

        for f in findings:
            if severity_order.get(f.severity, 0) >= threshold_level:
                return False

        return True

    def _extract_executive_summary(self, report: str) -> str:
        """Extract the executive summary section from the markdown report."""
        pattern = re.compile(
            r'#{1,3}\s*\d*\.?\s*Executive\s+[Ss]ummary\s*\n(.*?)(?=\n#{1,3}\s|\Z)',
            re.DOTALL | re.IGNORECASE,
        )
        match = pattern.search(report)
        if match:
            return match.group(1).strip()
        return "Executive summary not available — review the full report."
