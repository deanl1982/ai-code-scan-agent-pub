"""Unit tests for src.agent.security_scanner — SecurityScanner internals.

These tests exercise the scanner's internal methods (filtering, chunking,
message building, finding parsing, gate evaluation) without calling the
agent. The _run_agent method is mocked wherever needed.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.agent.config import AgentConfig
from src.agent.models import (
    FileContent,
    FindingSummary,
    ScanRequest,
    ScanResponse,
    ScanStatus,
    Severity,
    SeverityCounts,
)
from src.agent.security_scanner import SecurityScanner, MAX_CONTENT_CHARS


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def config():
    """Minimal valid AgentConfig for testing."""
    return AgentConfig(
        azure_ai_project_endpoint="https://test.cognitiveservices.azure.com/",
        model_deployment_name="claude-4-sonnet",
        agent_name="test-agent",
        max_file_size_kb=100,
        severity_gate="High",
    )


@pytest.fixture
def scanner(config):
    return SecurityScanner(config)


# ---------------------------------------------------------------------------
# _filter_files
# ---------------------------------------------------------------------------


class TestFilterFiles:
    def test_passes_small_files(self, scanner):
        files = [
            FileContent(path="a.py", content="x = 1"),
            FileContent(path="b.py", content="y = 2"),
        ]
        result = scanner._filter_files(files, [])
        assert len(result) == 2

    def test_filters_large_files(self, scanner):
        # Config has max_file_size_kb=100, so 101KB should be filtered
        large_content = "x" * (101 * 1024)
        files = [
            FileContent(path="big.py", content=large_content),
            FileContent(path="small.py", content="y = 2"),
        ]
        result = scanner._filter_files(files, [])
        assert len(result) == 1
        assert result[0].path == "small.py"

    def test_uses_size_bytes_field(self, scanner):
        files = [
            FileContent(path="big.py", content="small", size_bytes=200 * 1024),
        ]
        result = scanner._filter_files(files, [])
        assert len(result) == 0

    def test_exclude_patterns(self, scanner):
        files = [
            FileContent(path="node_modules/lodash/index.js", content="..."),
            FileContent(path="src/app.py", content="print()"),
        ]
        result = scanner._filter_files(files, ["node_modules/*"])
        assert len(result) == 1
        assert result[0].path == "src/app.py"

    def test_empty_input(self, scanner):
        assert scanner._filter_files([], []) == []


# ---------------------------------------------------------------------------
# _chunk_files
# ---------------------------------------------------------------------------


class TestChunkFiles:
    def test_single_chunk_small_files(self, scanner):
        files = [FileContent(path=f"{i}.py", content="x = 1") for i in range(5)]
        chunks = scanner._chunk_files(files)
        assert len(chunks) == 1
        assert len(chunks[0]) == 5

    def test_multiple_chunks_large_files(self, scanner):
        # Create files that exceed MAX_CONTENT_CHARS
        big_content = "x" * (MAX_CONTENT_CHARS // 2 + 1)
        files = [
            FileContent(path="a.py", content=big_content),
            FileContent(path="b.py", content=big_content),
            FileContent(path="c.py", content=big_content),
        ]
        chunks = scanner._chunk_files(files)
        assert len(chunks) >= 2

    def test_empty_input_returns_single_empty_chunk(self, scanner):
        chunks = scanner._chunk_files([])
        assert len(chunks) == 1
        assert chunks[0] == []


# ---------------------------------------------------------------------------
# _build_user_message
# ---------------------------------------------------------------------------


class TestBuildUserMessage:
    def test_single_chunk_message(self, scanner):
        request = ScanRequest(repository_name="my-repo")
        files = [FileContent(path="app.py", content="import os")]
        msg = scanner._build_user_message(request, files, ["Python"], [], 1, 1)
        assert "my-repo" in msg
        assert "app.py" in msg
        assert "import os" in msg
        assert "chunk 1 of 1" not in msg.lower()  # Single chunk doesn't mention chunk numbering

    def test_multi_chunk_message(self, scanner):
        request = ScanRequest(repository_name="my-repo")
        files = [FileContent(path="app.py", content="import os")]
        msg = scanner._build_user_message(request, files, ["Python"], [], 2, 3)
        assert "chunk 2 of 3" in msg.lower()

    def test_code_fence_language_hints(self, scanner):
        request = ScanRequest(repository_name="r")
        files = [
            FileContent(path="app.py", content="pass"),
            FileContent(path="index.js", content="null"),
        ]
        msg = scanner._build_user_message(request, files, ["Python", "JavaScript"], [], 1, 1)
        assert "```python" in msg
        assert "```javascript" in msg


# ---------------------------------------------------------------------------
# _parse_findings
# ---------------------------------------------------------------------------


class TestParseFindings:
    SAMPLE_REPORT = """
# Security Audit Report

## 2. Executive summary

Found 2 vulnerabilities.

## 3. Findings

### F-1: SQL Injection in login handler

**Severity**: Critical
**CVSS**: 9.8
**CWE**: CWE-89
**OWASP**: A03:2021 Injection

Found in `src/auth.py` at line 42.

### F-2: Hardcoded API key

**Severity**: Medium
**CVSS**: 5.5
**CWE**: CWE-798
**OWASP**: A07:2021 Identification and Authentication Failures

Found in `config.py`.
"""

    def test_parses_finding_ids(self, scanner):
        findings = scanner._parse_findings(self.SAMPLE_REPORT)
        ids = [f.finding_id for f in findings]
        assert "F-1" in ids
        assert "F-2" in ids

    def test_parses_severities(self, scanner):
        findings = scanner._parse_findings(self.SAMPLE_REPORT)
        sev_map = {f.finding_id: f.severity for f in findings}
        assert sev_map["F-1"] == Severity.CRITICAL
        assert sev_map["F-2"] == Severity.MEDIUM

    def test_parses_cvss_scores(self, scanner):
        findings = scanner._parse_findings(self.SAMPLE_REPORT)
        cvss_map = {f.finding_id: f.cvss_score for f in findings}
        assert cvss_map["F-1"] == 9.8
        assert cvss_map["F-2"] == 5.5

    def test_parses_cwe_ids(self, scanner):
        findings = scanner._parse_findings(self.SAMPLE_REPORT)
        cwe_map = {f.finding_id: f.cwe_id for f in findings}
        assert cwe_map["F-1"] == "CWE-89"
        assert cwe_map["F-2"] == "CWE-798"

    def test_parses_file_paths(self, scanner):
        findings = scanner._parse_findings(self.SAMPLE_REPORT)
        path_map = {f.finding_id: f.file_path for f in findings}
        assert path_map["F-1"] == "src/auth.py"
        assert path_map["F-2"] == "config.py"

    def test_empty_report(self, scanner):
        assert scanner._parse_findings("") == []

    def test_report_without_findings(self, scanner):
        assert scanner._parse_findings("# Report\nNo issues found.") == []


# ---------------------------------------------------------------------------
# _count_severities
# ---------------------------------------------------------------------------


class TestCountSeverities:
    def test_counts_each_level(self, scanner):
        findings = [
            FindingSummary(finding_id="F-1", severity=Severity.CRITICAL, cvss_score=9.0, title="a"),
            FindingSummary(finding_id="F-2", severity=Severity.CRITICAL, cvss_score=9.5, title="b"),
            FindingSummary(finding_id="F-3", severity=Severity.HIGH, cvss_score=7.0, title="c"),
            FindingSummary(finding_id="F-4", severity=Severity.MEDIUM, cvss_score=5.0, title="d"),
            FindingSummary(finding_id="F-5", severity=Severity.LOW, cvss_score=2.0, title="e"),
        ]
        counts = scanner._count_severities(findings)
        assert counts.critical == 2
        assert counts.high == 1
        assert counts.medium == 1
        assert counts.low == 1
        assert counts.total == 5

    def test_empty_findings(self, scanner):
        counts = scanner._count_severities([])
        assert counts.total == 0


# ---------------------------------------------------------------------------
# _evaluate_gate
# ---------------------------------------------------------------------------


class TestEvaluateGate:
    def test_passes_when_no_findings(self, scanner):
        assert scanner._evaluate_gate([], "High") is True

    def test_fails_when_critical_with_high_threshold(self, scanner):
        findings = [
            FindingSummary(finding_id="F-1", severity=Severity.CRITICAL, cvss_score=9.8, title="x"),
        ]
        assert scanner._evaluate_gate(findings, "High") is False

    def test_passes_when_low_with_high_threshold(self, scanner):
        findings = [
            FindingSummary(finding_id="F-1", severity=Severity.LOW, cvss_score=2.0, title="x"),
        ]
        assert scanner._evaluate_gate(findings, "High") is True

    def test_medium_with_medium_threshold(self, scanner):
        findings = [
            FindingSummary(finding_id="F-1", severity=Severity.MEDIUM, cvss_score=5.0, title="x"),
        ]
        assert scanner._evaluate_gate(findings, "Medium") is False

    def test_low_with_low_threshold(self, scanner):
        findings = [
            FindingSummary(finding_id="F-1", severity=Severity.LOW, cvss_score=2.0, title="x"),
        ]
        assert scanner._evaluate_gate(findings, "Low") is False

    def test_critical_only_threshold(self, scanner):
        findings = [
            FindingSummary(finding_id="F-1", severity=Severity.HIGH, cvss_score=7.0, title="x"),
        ]
        assert scanner._evaluate_gate(findings, "Critical") is True


# ---------------------------------------------------------------------------
# _extract_executive_summary
# ---------------------------------------------------------------------------


class TestExtractExecutiveSummary:
    def test_extracts_summary(self, scanner):
        report = """
## 2. Executive summary

This repository has 3 critical vulnerabilities.

## 3. Findings
"""
        summary = scanner._extract_executive_summary(report)
        assert "3 critical vulnerabilities" in summary

    def test_missing_summary(self, scanner):
        summary = scanner._extract_executive_summary("# Just a title")
        assert "not available" in summary.lower()


# ---------------------------------------------------------------------------
# scan (integration of internals, LLM mocked)
# ---------------------------------------------------------------------------


class TestScanEndToEnd:
    @pytest.mark.asyncio
    async def test_successful_scan(self, scanner):
        """Full scan flow with mocked LLM response."""
        llm_response = """
# SECURITY_AUDIT.md

## 2. Executive summary

Found 1 critical SQL injection vulnerability.

## 3. Findings

### F-1: SQL Injection

**Severity**: Critical
**CVSS**: 9.8
**CWE**: CWE-89
**OWASP**: A03:2021 Injection

Found in `app.py`.

## 4. Conclusion

Fix immediately.
"""
        scanner._run_agent = AsyncMock(return_value=llm_response)

        request = ScanRequest(
            scan_id="test-scan-1",
            repository_name="test-repo",
            files=[FileContent(path="app.py", content="cursor.execute(f'SELECT * FROM users WHERE id={user_id}')")],
        )

        response = await scanner.scan(request)

        assert response.status == ScanStatus.COMPLETED
        assert response.scan_id == "test-scan-1"
        assert response.severity_counts.critical == 1
        assert response.severity_counts.total == 1
        assert response.gate_passed is False  # Critical finding fails High gate
        assert len(response.findings) == 1
        assert response.findings[0].cwe_id == "CWE-89"

    @pytest.mark.asyncio
    async def test_scan_with_no_findings(self, scanner):
        """Scan returning a clean report."""
        llm_response = """
# SECURITY_AUDIT.md

## 2. Executive summary

No vulnerabilities found. The code follows secure coding practices.

## 3. Findings

No findings.
"""
        scanner._run_agent = AsyncMock(return_value=llm_response)

        request = ScanRequest(
            scan_id="clean-scan",
            repository_name="secure-repo",
            files=[FileContent(path="main.py", content="print('hello')")],
        )

        response = await scanner.scan(request)

        assert response.status == ScanStatus.COMPLETED
        assert response.severity_counts.total == 0
        assert response.gate_passed is True

    @pytest.mark.asyncio
    async def test_scan_failure(self, scanner):
        """Scan that fails due to an LLM error."""
        scanner._run_agent = AsyncMock(side_effect=RuntimeError("LLM unavailable"))

        request = ScanRequest(
            scan_id="fail-scan",
            repository_name="repo",
            files=[FileContent(path="x.py", content="pass")],
        )

        response = await scanner.scan(request)

        assert response.status == ScanStatus.FAILED
        assert "LLM unavailable" in response.error_message
        assert response.gate_passed is False
