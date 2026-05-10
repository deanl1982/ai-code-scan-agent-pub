"""
main.py — CLI entry point for the AI Code Scan Agent.

Invoked by Azure DevOps pipelines (or locally) to run a security scan
against repository files using the Foundry-native agent.

Usage:
    python -m src.agent.main --request scan_request.json
    python -m src.agent.main --repo my-repo --files src/app.py src/auth.py

The scan request can be provided as:
  1. A JSON file (--request path/to/scan_request.json)
  2. Inline arguments (--repo, --files, --project, --pr-id)

Output:
  - JSON scan response to stdout
  - Markdown report to --output file (if specified)
  - Exit code 0 if gate passes, 1 if gate fails, 2 on error
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .config import AgentConfig
from .devops_client import DevOpsClient
from .fix_generator import FixGenerator
from .models import FileContent, ScanRequest, ScanResponse, ScanStatus
from .security_scanner import SecurityScanner

# ---------------------------------------------------------------------------
# Logging configuration
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger("ai-code-scan-agent")


# ---------------------------------------------------------------------------
# CLI argument parsing
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AI Code Scan Agent — Foundry-native security scanner",
    )

    # Input mode: JSON request file OR inline arguments
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument(
        "--request", type=str,
        help="Path to a JSON file containing the ScanRequest payload",
    )
    input_group.add_argument(
        "--files", nargs="+", type=str,
        help="Paths to source files to scan",
    )

    # Inline mode arguments
    parser.add_argument("--repo", type=str, default="unknown",
                        help="Repository name (used in report metadata)")
    parser.add_argument("--project", type=str, default="",
                        help="Azure DevOps project name (for PR comments)")
    parser.add_argument("--pr-id", type=int, default=0,
                        help="Pull request ID (for PR comments)")
    parser.add_argument("--scan-id", type=str, default="",
                        help="Scan ID (auto-generated if not provided)")

    # Output options
    parser.add_argument("--output", type=str, default="",
                        help="Write markdown report to this file")
    parser.add_argument("--json-output", type=str, default="",
                        help="Write JSON response to this file")

    return parser.parse_args()


def build_scan_request(args: argparse.Namespace) -> ScanRequest:
    """Build a ScanRequest from CLI arguments."""
    if args.request:
        # Load from JSON file
        request_path = Path(args.request)
        if not request_path.exists():
            logger.error("Request file not found: %s", args.request)
            sys.exit(2)
        data = json.loads(request_path.read_text())
        return ScanRequest(**data)

    # Build from inline arguments
    scan_id = args.scan_id or f"scan-{uuid.uuid4().hex[:8]}"
    files = []
    for file_path in args.files:
        p = Path(file_path)
        if not p.exists():
            logger.warning("File not found, skipping: %s", file_path)
            continue
        content = p.read_text(errors="replace")
        files.append(FileContent(
            path=file_path,
            content=content,
            size_bytes=p.stat().st_size,
        ))

    if not files:
        logger.error("No valid files to scan")
        sys.exit(2)

    return ScanRequest(
        scan_id=scan_id,
        repository_name=args.repo,
        files=files,
        project_name=args.project or "",
        pull_request_id=int(args.pr_id) if args.pr_id else None,
    )


# ---------------------------------------------------------------------------
# Main scan workflow
# ---------------------------------------------------------------------------


async def run_scan(config: AgentConfig, request: ScanRequest) -> ScanResponse:
    """Execute the security scan and optionally post PR comments."""
    scanner = SecurityScanner(config)
    response = await scanner.scan(request)

    # Post PR comment if scan completed and we have PR details
    if (
        response.status == ScanStatus.COMPLETED
        and request.pull_request_id
        and request.project_name
        and config.azure_devops_org_url
        and config.azure_devops_pat
    ):
        logger.info("Posting scan summary to PR #%d", request.pull_request_id)
        devops = DevOpsClient(config)
        await devops.post_pr_comment(
            project_name=request.project_name,
            repository_id=request.repository_name,
            pull_request_id=request.pull_request_id,
            executive_summary=response.executive_summary,
            severity_counts=response.severity_counts,
            findings=response.findings,
            gate_passed=response.gate_passed,
        )

    # Create work items for each finding
    if (
        response.status == ScanStatus.COMPLETED
        and response.findings
        and config.azure_devops_org_url
        and config.azure_devops_pat
        and config.azure_devops_area_path
        and request.project_name
    ):
        logger.info(
            "Creating %d work items in area path '%s'",
            len(response.findings),
            config.azure_devops_area_path,
        )
        devops = DevOpsClient(config)
        build_id = os.environ.get("BUILD_BUILDID", "")
        work_items = await devops.create_work_items(
            project_name=request.project_name,
            repository_name=request.repository_name,
            area_path=config.azure_devops_area_path,
            findings=response.findings,
            scan_id=request.scan_id,
            pull_request_id=request.pull_request_id,
            build_id=build_id or None,
        )
        if work_items:
            logger.info(
                "Created %d work items: %s",
                len(work_items),
                ", ".join(f"#{wi['work_item_id']}" for wi in work_items),
            )

    # Resolve work items for findings no longer present
    if (
        response.status == ScanStatus.COMPLETED
        and config.azure_devops_org_url
        and config.azure_devops_pat
        and config.azure_devops_area_path
        and request.project_name
    ):
        devops = DevOpsClient(config)
        build_id = os.environ.get("BUILD_BUILDID", "")
        resolved = await devops.resolve_work_items(
            project_name=request.project_name,
            area_path=config.azure_devops_area_path,
            current_findings=response.findings,
            scan_id=request.scan_id,
            build_id=build_id or None,
        )
        if resolved:
            logger.info(
                "Resolved %d work items: %s",
                len(resolved),
                ", ".join(f"#{r['work_item_id']}" for r in resolved),
            )

    # Generate fixes and create/update fix PR
    if (
        response.status == ScanStatus.COMPLETED
        and response.findings
        and config.create_fix_pr
        and config.azure_devops_org_url
        and config.azure_devops_pat
        and request.project_name
    ):
        await _run_fix_pipeline(config, request, response)

    return response


async def _run_fix_pipeline(
    config: AgentConfig,
    request: ScanRequest,
    response: ScanResponse,
) -> None:
    """Generate fixes, validate them, and create/update a fix PR."""
    logger.info("Starting fix generation for %d findings", len(response.findings))

    fix_gen = FixGenerator(config)

    # Step 1: Generate fixes
    fix_results = await fix_gen.generate_fixes(
        findings=response.findings,
        files=request.files,
    )

    if not fix_results:
        logger.info("No fixes generated — skipping fix PR")
        return

    # Step 2: Validate fixes by re-scanning
    logger.info("Validating %d fix(es) via re-scan", len(fix_results))
    validation = await fix_gen.validate_fixes(
        fix_results=fix_results,
        original_request=request,
        original_findings=response.findings,
    )

    # Only include validated fixes (or all if none passed — let humans decide)
    validated_fixes = [fr for fr in fix_results if fr.validated]
    if not validated_fixes:
        logger.warning(
            "No fixes passed validation — including all %d for human review",
            len(fix_results),
        )
        validated_fixes = fix_results

    # Step 3: Build fix dicts for the DevOps client
    fixes_for_pr = [
        {
            "path": f"/{fr.path}" if not fr.path.startswith("/") else fr.path,
            "content": fr.fixed_content,
            "description": fr.description,
        }
        for fr in validated_fixes
    ]

    # Compute severity counts for addressed findings
    addressed_ids = set()
    for fr in validated_fixes:
        addressed_ids.update(fr.findings_addressed)
    addressed_findings = [
        f for f in response.findings if f.finding_id in addressed_ids
    ]

    devops = DevOpsClient(config)

    # Step 4: Check for an existing fix PR to update
    source_branch = ""
    if request.pull_request_id and request.repository_name:
        source_branch = os.environ.get("SYSTEM_PULLREQUEST_SOURCEBRANCH", "")

    if source_branch:
        existing_pr = await devops.find_existing_fix_pr(
            project_name=request.project_name,
            repository_id=request.repository_name,
            target_branch=source_branch,
        )
    else:
        existing_pr = None

    if existing_pr:
        # Update the existing fix PR
        result = await devops.update_fix_pr(
            project_name=request.project_name,
            repository_id=request.repository_name,
            existing_pr=existing_pr,
            fixes=fixes_for_pr,
            findings=addressed_findings,
            severity_counts=response.severity_counts,
            validation=validation,
            pull_request_id=request.pull_request_id,
        )
    else:
        # Create a new fix branch and PR
        result = await devops.create_fix_branch_and_pr(
            project_name=request.project_name,
            repository_id=request.repository_name,
            source_branch=source_branch or "main",
            fixes=fixes_for_pr,
            findings=addressed_findings,
            severity_counts=response.severity_counts,
            pull_request_id=request.pull_request_id,
        )
        if result.created:
            result.validation = validation

    if result.created:
        logger.info("Fix PR ready: %s (%s)", result.pr_url, result.message)
        response.fix_pr = result
    else:
        logger.warning("Fix PR not created: %s", result.message)


def main() -> None:
    args = parse_args()

    # Load configuration
    try:
        config = AgentConfig.from_env()
    except ValueError as e:
        logger.error("Configuration error: %s", e)
        sys.exit(2)

    if not config.agent_name:
        logger.error(
            "AGENT_NAME not set. "
            "Run 'python -m src.agent.setup_agent' first to create the agent."
        )
        sys.exit(2)

    # Build scan request
    request = build_scan_request(args)
    logger.info("Scan request: id=%s, repo=%s, files=%d",
                request.scan_id, request.repository_name, len(request.files))

    # Run the scan
    response = asyncio.run(run_scan(config, request))

    # Write outputs
    response_json = response.model_dump(mode="json")

    if args.output and response.report_markdown:
        Path(args.output).write_text(response.report_markdown)
        logger.info("Report written to %s", args.output)

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(response_json, indent=2))
        logger.info("JSON response written to %s", args.json_output)

    # Always print JSON to stdout for pipeline consumption
    print(json.dumps(response_json))

    # Exit code based on scan result
    if response.status == ScanStatus.FAILED:
        logger.error("Scan failed: %s", response.error_message)
        sys.exit(2)
    elif not response.gate_passed:
        logger.warning("Security gate FAILED — findings at or above %s severity",
                        response.gate_threshold)
        sys.exit(1)
    else:
        logger.info("Security gate PASSED")
        sys.exit(0)


if __name__ == "__main__":
    main()

