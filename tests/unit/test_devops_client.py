"""Unit tests for src.agent.devops_client — DevOpsClient."""

import base64
import pytest
from unittest.mock import AsyncMock, patch

import httpx
import respx

from src.agent.config import AgentConfig
from src.agent.devops_client import DevOpsClient
from src.agent.models import FindingSummary, FixPRResult, Severity, SeverityCounts


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def config():
    return AgentConfig(
        azure_ai_project_endpoint="https://test.cognitiveservices.azure.com/",
        azure_devops_org_url="https://dev.azure.com/myorg",
        azure_devops_pat="test-pat-token",
    )


@pytest.fixture
def config_no_pat():
    return AgentConfig(
        azure_ai_project_endpoint="https://test.cognitiveservices.azure.com/",
        azure_devops_org_url="https://dev.azure.com/myorg",
        azure_devops_pat="",
    )


@pytest.fixture
def client(config):
    return DevOpsClient(config)


@pytest.fixture
def client_no_pat(config_no_pat):
    return DevOpsClient(config_no_pat)


# ---------------------------------------------------------------------------
# Auth header
# ---------------------------------------------------------------------------


class TestAuthHeader:
    def test_builds_basic_auth(self, client):
        expected_token = base64.b64encode(b":test-pat-token").decode()
        assert client._auth_header == f"Basic {expected_token}"

    def test_no_pat_empty_header(self, client_no_pat):
        assert client_no_pat._auth_header == ""


# ---------------------------------------------------------------------------
# _normalize_branch_ref
# ---------------------------------------------------------------------------


class TestNormalizeBranchRef:
    def test_adds_prefix(self, client):
        assert client._normalize_branch_ref("main") == "refs/heads/main"

    def test_preserves_existing_prefix(self, client):
        assert client._normalize_branch_ref("refs/heads/main") == "refs/heads/main"

    def test_feature_branch(self, client):
        assert client._normalize_branch_ref("feature/my-branch") == "refs/heads/feature/my-branch"


# ---------------------------------------------------------------------------
# _build_pr_description
# ---------------------------------------------------------------------------


class TestBuildPRDescription:
    def test_includes_severity_table(self, client):
        counts = SeverityCounts(critical=1, high=2, medium=0, low=3, total=6)
        desc = client._build_pr_description([], counts)
        assert "| Critical | 1 |" in desc
        assert "| High | 2 |" in desc
        assert "Human Review Required" in desc

    def test_includes_findings(self, client):
        findings = [
            FindingSummary(finding_id="F-1", severity=Severity.HIGH, cvss_score=7.0, title="SQL Injection"),
        ]
        counts = SeverityCounts(high=1, total=1)
        desc = client._build_pr_description(findings, counts)
        assert "F-1" in desc
        assert "SQL Injection" in desc

    def test_includes_original_pr_link(self, client):
        desc = client._build_pr_description([], SeverityCounts(), original_pr_id=42)
        assert "#42" in desc

    def test_truncates_long_findings_list(self, client):
        findings = [
            FindingSummary(finding_id=f"F-{i}", severity=Severity.LOW, cvss_score=2.0, title=f"Finding {i}")
            for i in range(25)
        ]
        counts = SeverityCounts(low=25, total=25)
        desc = client._build_pr_description(findings, counts)
        assert "and 5 more" in desc


# ---------------------------------------------------------------------------
# create_fix_branch_and_pr — no PAT
# ---------------------------------------------------------------------------


class TestCreateFixPRNoPat:
    @pytest.mark.asyncio
    async def test_returns_not_created_without_pat(self, client_no_pat):
        result = await client_no_pat.create_fix_branch_and_pr(
            project_name="proj",
            repository_id="repo",
            source_branch="main",
            fixes=[{"path": "a.py", "content": "fixed", "description": "fix"}],
            findings=[],
            severity_counts=SeverityCounts(),
        )
        assert result.created is False
        assert "PAT" in result.message


class TestCreateFixPRNoFixes:
    @pytest.mark.asyncio
    async def test_returns_not_created_when_empty_fixes(self, client):
        result = await client.create_fix_branch_and_pr(
            project_name="proj",
            repository_id="repo",
            source_branch="main",
            fixes=[],
            findings=[],
            severity_counts=SeverityCounts(),
        )
        assert result.created is False
        assert "No fixable" in result.message


# ---------------------------------------------------------------------------
# post_pr_comment — no PAT
# ---------------------------------------------------------------------------


class TestPostPRCommentNoPat:
    @pytest.mark.asyncio
    async def test_returns_false_without_pat(self, client_no_pat):
        result = await client_no_pat.post_pr_comment(
            project_name="proj",
            repository_id="repo",
            pull_request_id=1,
            executive_summary="summary",
            severity_counts=SeverityCounts(),
            findings=[],
            gate_passed=True,
        )
        assert result is False


# ---------------------------------------------------------------------------
# Static helpers for work item resolution
# ---------------------------------------------------------------------------


class TestFindingSignature:
    def test_normalises_case_and_whitespace(self):
        assert DevOpsClient._finding_signature("SQL Injection ") == "sql injection"

    def test_empty_string(self):
        assert DevOpsClient._finding_signature("") == ""


class TestExtractFindingTitle:
    def test_extracts_title_from_standard_pattern(self):
        title = "[High] F-1: SQL injection in get_user_by_name"
        assert DevOpsClient._extract_finding_title(title) == "SQL injection in get_user_by_name"

    def test_extracts_title_from_critical(self):
        title = "[Critical] F-3: OS command injection via subprocess"
        assert DevOpsClient._extract_finding_title(title) == "OS command injection via subprocess"

    def test_returns_empty_for_unparseable(self):
        assert DevOpsClient._extract_finding_title("No colon here") == ""

    def test_handles_colon_in_finding_title(self):
        title = "[Medium] F-5: CWE-798: Hardcoded credentials"
        assert DevOpsClient._extract_finding_title(title) == "CWE-798: Hardcoded credentials"


class TestBuildResolutionComment:
    def test_includes_scan_id(self):
        comment = DevOpsClient._build_resolution_comment("scan-123", None)
        assert "scan-123" in comment
        assert "Resolved" in comment

    def test_includes_build_id(self):
        comment = DevOpsClient._build_resolution_comment("scan-123", "456")
        assert "build #456" in comment


# ---------------------------------------------------------------------------
# resolve_work_items — no PAT
# ---------------------------------------------------------------------------


class TestResolveWorkItemsNoPat:
    @pytest.mark.asyncio
    async def test_returns_empty_without_pat(self, client_no_pat):
        result = await client_no_pat.resolve_work_items(
            project_name="proj",
            area_path="Proj\\Team",
            current_findings=[],
            scan_id="scan-1",
        )
        assert result == []


# ---------------------------------------------------------------------------
# resolve_work_items — with mocked API
# ---------------------------------------------------------------------------


def _make_finding(finding_id: str, title: str, severity: str = "High") -> FindingSummary:
    return FindingSummary(
        finding_id=finding_id,
        severity=Severity(severity),
        cvss_score=7.5,
        title=title,
        cwe_id="CWE-89",
        owasp_category="A03:2021",
        file_path="app.py",
        line_number=10,
        description="desc",
        attacker_scenario="scenario",
        fix="fix",
        effort="Quick fix",
    )


class TestResolveWorkItemsCleanScan:
    """When scan finds 0 issues, all open security work items should be closed."""

    @pytest.mark.asyncio
    async def test_closes_all_open_items_on_clean_scan(self, client):
        wiql_response = {"workItems": [{"id": 33}, {"id": 34}]}
        details_response = {
            "value": [
                {"id": 33, "fields": {"System.Title": "[High] F-1: SQL injection", "System.State": "New"}},
                {"id": 34, "fields": {"System.Title": "[High] F-2: Hardcoded API key", "System.State": "New"}},
            ]
        }

        with respx.mock:
            respx.post(url__regex=r".*/wiql.*").mock(
                return_value=httpx.Response(200, json=wiql_response)
            )
            respx.get(url__regex=r".*/workitems\?ids=.*").mock(
                return_value=httpx.Response(200, json=details_response)
            )
            respx.patch(url__regex=r".*/workitems/\d+.*").mock(
                return_value=httpx.Response(200, json={})
            )

            result = await client.resolve_work_items(
                project_name="proj",
                area_path="Proj\\Team",
                current_findings=[],  # clean scan
                scan_id="scan-99",
                build_id="52",
            )

        assert len(result) == 2
        assert result[0]["work_item_id"] == 33
        assert result[0]["state"] == "Done"
        assert result[1]["work_item_id"] == 34


class TestResolveWorkItemsPartialFix:
    """When some findings remain, only resolved items should be closed."""

    @pytest.mark.asyncio
    async def test_closes_only_resolved_items(self, client):
        wiql_response = {"workItems": [{"id": 33}, {"id": 34}]}
        details_response = {
            "value": [
                {"id": 33, "fields": {"System.Title": "[High] F-1: SQL injection", "System.State": "New"}},
                {"id": 34, "fields": {"System.Title": "[High] F-2: Hardcoded API key", "System.State": "New"}},
            ]
        }

        # F-2 still present in current scan (different finding ID but same title)
        still_present = _make_finding("F-2", "Hardcoded API key")

        with respx.mock:
            respx.post(url__regex=r".*/wiql.*").mock(
                return_value=httpx.Response(200, json=wiql_response)
            )
            respx.get(url__regex=r".*/workitems\?ids=.*").mock(
                return_value=httpx.Response(200, json=details_response)
            )
            respx.patch(url__regex=r".*/workitems/\d+.*").mock(
                return_value=httpx.Response(200, json={})
            )

            result = await client.resolve_work_items(
                project_name="proj",
                area_path="Proj\\Team",
                current_findings=[still_present],
                scan_id="scan-100",
            )

        # Only F-1 (SQL injection) should be closed; F-2 is still active
        assert len(result) == 1
        assert result[0]["work_item_id"] == 33
        assert result[0]["title"] == "[High] F-1: SQL injection"


class TestResolveWorkItemsNoOpenItems:
    """When there are no open security work items, nothing to resolve."""

    @pytest.mark.asyncio
    async def test_returns_empty_when_no_open_items(self, client):
        with respx.mock:
            respx.post(url__regex=r".*/wiql.*").mock(
                return_value=httpx.Response(200, json={"workItems": []})
            )

            result = await client.resolve_work_items(
                project_name="proj",
                area_path="Proj\\Team",
                current_findings=[],
                scan_id="scan-101",
            )

        assert result == []
