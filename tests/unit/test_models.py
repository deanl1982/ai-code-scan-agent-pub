"""Unit tests for src.agent.models — Pydantic request/response schemas."""

import pytest
from pydantic import ValidationError

from src.agent.models import (
    FileContent,
    FindingSummary,
    FixPRResult,
    ScanRequest,
    ScanResponse,
    ScanStatus,
    Severity,
    SeverityCounts,
)


class TestSeverityEnum:
    """Tests for the Severity enum."""

    def test_severity_values(self):
        assert Severity.CRITICAL.value == "Critical"
        assert Severity.HIGH.value == "High"
        assert Severity.MEDIUM.value == "Medium"
        assert Severity.LOW.value == "Low"

    def test_severity_from_string(self):
        assert Severity("Critical") == Severity.CRITICAL
        assert Severity("Low") == Severity.LOW

    def test_invalid_severity(self):
        with pytest.raises(ValueError):
            Severity("Extreme")


class TestScanStatus:
    def test_status_values(self):
        assert ScanStatus.COMPLETED.value == "completed"
        assert ScanStatus.FAILED.value == "failed"


class TestFileContent:
    def test_basic(self):
        f = FileContent(path="src/app.py", content="print('hi')")
        assert f.path == "src/app.py"
        assert f.size_bytes == 0

    def test_with_size(self):
        f = FileContent(path="x.js", content="a", size_bytes=1024)
        assert f.size_bytes == 1024


class TestScanRequest:
    def test_minimal(self):
        req = ScanRequest(repository_name="myrepo")
        assert req.repository_name == "myrepo"
        assert req.files == []
        assert req.pull_request_id is None
        assert req.create_fix_pr is None

    def test_with_files(self):
        req = ScanRequest(
            repository_name="myrepo",
            files=[
                FileContent(path="a.py", content="x = 1"),
                FileContent(path="b.js", content="var y = 2;"),
            ],
        )
        assert len(req.files) == 2

    def test_auto_scan_id(self):
        req = ScanRequest(repository_name="r")
        assert req.scan_id  # auto-generated, non-empty


class TestFindingSummary:
    def test_basic(self):
        f = FindingSummary(
            finding_id="F-1",
            severity=Severity.HIGH,
            cvss_score=7.5,
            title="SQL Injection",
        )
        assert f.finding_id == "F-1"
        assert f.severity == Severity.HIGH
        assert f.cwe_id == ""

    def test_cvss_bounds(self):
        with pytest.raises(ValidationError):
            FindingSummary(finding_id="F-1", severity=Severity.LOW, cvss_score=11.0, title="x")
        with pytest.raises(ValidationError):
            FindingSummary(finding_id="F-1", severity=Severity.LOW, cvss_score=-1.0, title="x")


class TestSeverityCounts:
    def test_defaults(self):
        sc = SeverityCounts()
        assert sc.critical == 0
        assert sc.total == 0

    def test_with_values(self):
        sc = SeverityCounts(critical=2, high=3, medium=1, low=5, total=11)
        assert sc.total == 11


class TestFixPRResult:
    def test_not_created(self):
        r = FixPRResult(created=False, message="No fixes needed")
        assert r.created is False
        assert r.pr_url == ""

    def test_created(self):
        r = FixPRResult(
            created=True,
            pr_url="https://dev.azure.com/org/project/_git/repo/pullrequest/1",
            branch_name="fix/security-scan-20250101",
            files_modified=3,
        )
        assert r.created is True
        assert r.files_modified == 3


class TestScanResponse:
    def test_completed(self):
        resp = ScanResponse(
            scan_id="test-1",
            status=ScanStatus.COMPLETED,
            gate_passed=True,
        )
        assert resp.status == ScanStatus.COMPLETED
        assert resp.findings == []
        assert resp.gate_passed is True

    def test_failed(self):
        resp = ScanResponse(
            scan_id="test-2",
            status=ScanStatus.FAILED,
            error_message="LLM timeout",
            gate_passed=False,
        )
        assert resp.error_message == "LLM timeout"

    def test_serialization_roundtrip(self):
        resp = ScanResponse(
            scan_id="test-3",
            status=ScanStatus.COMPLETED,
            severity_counts=SeverityCounts(critical=1, total=1),
            findings=[
                FindingSummary(
                    finding_id="F-1",
                    severity=Severity.CRITICAL,
                    cvss_score=9.8,
                    title="RCE via eval()",
                )
            ],
            gate_passed=False,
        )
        data = resp.model_dump(mode="json")
        assert data["scan_id"] == "test-3"
        assert data["findings"][0]["severity"] == "Critical"
        # Round-trip
        resp2 = ScanResponse(**data)
        assert resp2.findings[0].finding_id == "F-1"
