"""
models.py — Pydantic data models for the AI Code Scan Agent.

Defines the request and response schemas used by the agent's HTTP API.
These models enforce validation at the system boundary (incoming requests)
and provide structured output for pipeline consumption.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    """Severity levels for security findings, ordered by impact."""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class ScanStatus(str, Enum):
    """Status of a scan operation."""
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


# ---------------------------------------------------------------------------
# Request models — what the pipeline sends to the agent
# ---------------------------------------------------------------------------


class FileContent(BaseModel):
    """A single file from the repository to be scanned."""

    # Relative path within the repository (e.g. "src/app.py")
    path: str = Field(..., description="Relative file path within the repository")

    # The full text content of the file
    content: str = Field(..., description="File content as a string")

    # File size in bytes (used for filtering against MAX_FILE_SIZE_KB)
    size_bytes: int = Field(0, description="File size in bytes")


class ScanRequest(BaseModel):
    """
    Request payload sent by the Azure DevOps pipeline to trigger a scan.

    The pipeline packages the repository files and metadata, then POSTs
    this payload to the agent's /responses endpoint.
    """

    # Identifier for this scan (used for tracking and idempotency)
    scan_id: str = Field(
        default_factory=lambda: datetime.utcnow().strftime("%Y%m%d%H%M%S"),
        description="Unique identifier for this scan run",
    )

    # Repository metadata
    repository_name: str = Field(..., description="Name of the repository being scanned")
    repository_url: str = Field("", description="URL of the repository (for linking in reports)")
    branch_name: str = Field("", description="Branch being scanned (typically the PR source branch)")
    pull_request_id: Optional[int] = Field(None, description="Azure DevOps PR ID, if triggered by a PR")
    project_name: str = Field("", description="Azure DevOps project name")

    # The files to scan — list of path + content pairs
    files: list[FileContent] = Field(
        default_factory=list,
        description="Repository files to scan. Each entry has a path and content.",
    )

    # Optional: paths to exclude from scanning (glob patterns)
    exclude_patterns: list[str] = Field(
        default_factory=list,
        description="Glob patterns for paths to exclude (e.g. 'node_modules/**')",
    )

    # Whether to attempt generating fix suggestions and creating a PR
    create_fix_pr: Optional[bool] = Field(
        None,
        description="Override the agent's default CREATE_FIX_PR setting for this scan",
    )


# ---------------------------------------------------------------------------
# Response models — what the agent returns to the pipeline
# ---------------------------------------------------------------------------


class FindingSummary(BaseModel):
    """Summary of a single security finding (lightweight, for pipeline consumption)."""

    # Unique finding ID (e.g. "F-1", "F-2")
    finding_id: str = Field(..., description="Unique finding identifier")

    # Severity level
    severity: Severity = Field(..., description="Finding severity")

    # CVSS-equivalent score (0.0 - 10.0)
    cvss_score: float = Field(..., ge=0.0, le=10.0, description="CVSS 3.1 equivalent score")

    # Short title of the finding
    title: str = Field(..., description="One-line finding title")

    # CWE identifier (e.g. "CWE-89")
    cwe_id: str = Field("", description="CWE identifier")

    # OWASP Top 10 category (e.g. "A03:2021 Injection")
    owasp_category: str = Field("", description="OWASP Top 10 category")

    # File path where the finding was identified
    file_path: str = Field("", description="Primary file path for the finding")

    # Line number (if available)
    line_number: Optional[int] = Field(None, description="Line number in the file")

    # Detailed description of the vulnerability
    description: str = Field("", description="What's wrong — plain English explanation")

    # Concrete attacker scenario
    attacker_scenario: str = Field("", description="What an attacker could do")

    # Proposed code fix
    fix: str = Field("", description="Specific code fix with code example")

    # Effort estimate
    effort: str = Field("", description="Quick fix / Moderate / Significant refactor")


class SeverityCounts(BaseModel):
    """Counts of findings by severity level."""
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    total: int = 0


class FixResult(BaseModel):
    """Result of generating a fix for one file."""

    # File path in the repository
    path: str = Field(..., description="Relative file path")

    # Original file content (before fix)
    original_content: str = Field(..., description="Original file content")

    # Fixed file content (after fix)
    fixed_content: str = Field(..., description="Fixed file content")

    # Finding IDs addressed by this fix (e.g. ["F-1", "F-2"])
    findings_addressed: list[str] = Field(
        default_factory=list,
        description="Finding IDs addressed by this fix",
    )

    # Human-readable summary of the changes made
    description: str = Field("", description="Summary of changes")

    # Whether re-scan confirmed the fix resolves the findings
    validated: bool = Field(False, description="Whether re-scan validated this fix")


class ValidationReport(BaseModel):
    """Result of re-scanning fixed files to validate fixes."""

    # Finding IDs that no longer appear after the fix
    resolved_findings: list[str] = Field(
        default_factory=list,
        description="Finding IDs resolved by fixes",
    )

    # Finding IDs that still appear after the fix
    persisting_findings: list[str] = Field(
        default_factory=list,
        description="Finding IDs still present after fixes",
    )

    # Any new findings introduced by the fixes
    new_findings: list[FindingSummary] = Field(
        default_factory=list,
        description="New findings introduced by fixes",
    )

    # How many files were validated
    files_validated: int = Field(0, description="Number of files re-scanned")

    # How many files passed validation (all addressed findings resolved, no new ones)
    files_passed: int = Field(0, description="Number of files that passed validation")


class FixPRResult(BaseModel):
    """Result of the fix PR creation process."""

    # Whether a fix PR was created
    created: bool = Field(False, description="Whether a fix PR was created")

    # The URL of the created PR (if any)
    pr_url: str = Field("", description="URL of the created fix PR")

    # The branch name used for fixes
    branch_name: str = Field("", description="Name of the fix branch")

    # Number of files modified in the fix
    files_modified: int = Field(0, description="Number of files modified by fixes")

    # Human-readable message about the fix PR
    message: str = Field("", description="Status message about fix PR creation")

    # Validation summary (if validation was performed)
    validation: Optional[ValidationReport] = Field(
        None, description="Results of re-scan validation",
    )


class ScanResponse(BaseModel):
    """
    Response payload returned by the agent after completing a scan.

    Contains both the full markdown report and a structured summary
    that the pipeline can use for gating and PR comments.
    """

    # Scan metadata
    scan_id: str = Field(..., description="Scan ID matching the request")
    status: ScanStatus = Field(..., description="Final status of the scan")
    started_at: str = Field("", description="ISO 8601 timestamp when scan started")
    completed_at: str = Field("", description="ISO 8601 timestamp when scan completed")
    duration_seconds: float = Field(0.0, description="Total scan duration in seconds")

    # The full audit report in markdown format
    report_markdown: str = Field("", description="Full SECURITY_AUDIT.md content")

    # Structured findings summary for pipeline consumption
    severity_counts: SeverityCounts = Field(
        default_factory=SeverityCounts,
        description="Finding counts by severity",
    )
    findings: list[FindingSummary] = Field(
        default_factory=list,
        description="List of individual finding summaries",
    )

    # Severity gate result
    gate_passed: bool = Field(
        True,
        description="Whether the scan passed the severity gate (no findings at or above threshold)",
    )
    gate_threshold: str = Field("High", description="The severity threshold used for gating")

    # Fix PR result (if applicable)
    fix_pr: Optional[FixPRResult] = Field(None, description="Result of fix PR creation")

    # Error information (if scan failed)
    error_message: str = Field("", description="Error message if scan failed")

    # Executive summary (plain text, for PR comments)
    executive_summary: str = Field("", description="Plain-text executive summary for PR comments")
