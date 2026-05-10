"""Unit tests for src.agent.fix_generator — FixGenerator."""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch, PropertyMock

from src.agent.config import AgentConfig
from src.agent.fix_generator import FixGenerator
from src.agent.models import (
    FileContent,
    FindingSummary,
    FixResult,
    ScanRequest,
    ScanResponse,
    ScanStatus,
    Severity,
    SeverityCounts,
    ValidationReport,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def config():
    return AgentConfig(
        azure_ai_project_endpoint="https://test.services.ai.azure.com/api/projects/test-project",
        model_deployment_name="gpt-5.1-codex",
        agent_name="test-agent",
    )


@pytest.fixture
def fix_gen(config):
    return FixGenerator(config)


@pytest.fixture
def sample_findings():
    return [
        FindingSummary(
            finding_id="F-1",
            severity=Severity.CRITICAL,
            cvss_score=9.8,
            title="SQL Injection",
            cwe_id="CWE-89",
            owasp_category="A03:2021",
            file_path="app.py",
            line_number=15,
            description="User input concatenated into SQL query",
            fix="Use parameterised queries",
        ),
        FindingSummary(
            finding_id="F-2",
            severity=Severity.HIGH,
            cvss_score=7.5,
            title="Hardcoded Secret",
            cwe_id="CWE-798",
            owasp_category="A07:2021",
            file_path="config.py",
            line_number=3,
            description="API key hardcoded in source",
            fix="Use environment variables",
        ),
    ]


@pytest.fixture
def sample_files():
    return [
        FileContent(
            path="app.py",
            content='import sqlite3\nconn = sqlite3.connect("db.sqlite")\ndef get_user(name):\n    return conn.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n',
            size_bytes=100,
        ),
        FileContent(
            path="config.py",
            content='API_KEY = "sk-hardcoded-secret-123"\nDEBUG = True\n',
            size_bytes=50,
        ),
    ]


# ---------------------------------------------------------------------------
# _strip_code_fences
# ---------------------------------------------------------------------------


class TestStripCodeFences:
    def test_no_fences(self):
        code = "import os\nprint('hello')"
        assert FixGenerator._strip_code_fences(code) == code

    def test_strips_python_fence(self):
        code = "```python\nimport os\nprint('hello')\n```"
        assert FixGenerator._strip_code_fences(code) == "import os\nprint('hello')"

    def test_strips_plain_fence(self):
        code = "```\nimport os\n```"
        assert FixGenerator._strip_code_fences(code) == "import os"

    def test_preserves_inner_content(self):
        code = "```js\nconst x = 1;\nconst y = 2;\n```"
        result = FixGenerator._strip_code_fences(code)
        assert "const x = 1;" in result
        assert "const y = 2;" in result
        assert "```" not in result


# ---------------------------------------------------------------------------
# generate_fixes — grouping and filtering
# ---------------------------------------------------------------------------


class TestGenerateFixesGrouping:
    @pytest.mark.asyncio
    async def test_no_findings_returns_empty(self, fix_gen, sample_files):
        results = await fix_gen.generate_fixes(findings=[], files=sample_files)
        assert results == []

    @pytest.mark.asyncio
    async def test_findings_without_fix_field_skipped(self, fix_gen, sample_files):
        findings = [
            FindingSummary(
                finding_id="F-1",
                severity=Severity.LOW,
                cvss_score=2.0,
                title="Info disclosure",
                file_path="app.py",
                fix="",  # empty fix
            ),
        ]
        results = await fix_gen.generate_fixes(findings=findings, files=sample_files)
        assert results == []

    @pytest.mark.asyncio
    async def test_findings_without_file_path_skipped(self, fix_gen, sample_files):
        findings = [
            FindingSummary(
                finding_id="F-1",
                severity=Severity.LOW,
                cvss_score=2.0,
                title="General issue",
                file_path="",
                fix="Do something",
            ),
        ]
        results = await fix_gen.generate_fixes(findings=findings, files=sample_files)
        assert results == []

    @pytest.mark.asyncio
    async def test_file_not_in_request_skipped(self, fix_gen):
        findings = [
            FindingSummary(
                finding_id="F-1",
                severity=Severity.HIGH,
                cvss_score=7.0,
                title="Issue",
                file_path="nonexistent.py",
                fix="Fix it",
            ),
        ]
        files = [FileContent(path="other.py", content="print('hi')", size_bytes=10)]
        results = await fix_gen.generate_fixes(findings=findings, files=files)
        assert results == []

    @pytest.mark.asyncio
    async def test_unchanged_content_skipped(self, fix_gen, sample_files, sample_findings):
        """If the LLM returns the same content, the fix is skipped."""
        # Mock _generate_fix_for_file to return original content
        original = sample_files[0].content
        fix_gen._generate_fix_for_file = AsyncMock(return_value=original)

        # Only include the finding for app.py
        findings = [sample_findings[0]]
        results = await fix_gen.generate_fixes(findings=findings, files=sample_files)
        assert results == []

    @pytest.mark.asyncio
    async def test_successful_fix_returned(self, fix_gen, sample_files, sample_findings):
        """A successful fix is returned with correct metadata."""
        fixed_code = 'import sqlite3\nconn = sqlite3.connect("db.sqlite")\ndef get_user(name):\n    return conn.execute("SELECT * FROM users WHERE name = ?", (name,))\n'
        fix_gen._generate_fix_for_file = AsyncMock(return_value=fixed_code)

        findings = [sample_findings[0]]
        results = await fix_gen.generate_fixes(findings=findings, files=sample_files)

        assert len(results) == 1
        assert results[0].path == "app.py"
        assert results[0].fixed_content == fixed_code
        assert results[0].findings_addressed == ["F-1"]
        assert "SQL Injection" in results[0].description

    @pytest.mark.asyncio
    async def test_llm_error_handled_gracefully(self, fix_gen, sample_files, sample_findings):
        """If the LLM call fails, the fix is skipped without crashing."""
        fix_gen._generate_fix_for_file = AsyncMock(
            side_effect=RuntimeError("LLM unavailable")
        )
        findings = [sample_findings[0]]
        results = await fix_gen.generate_fixes(findings=findings, files=sample_files)
        assert results == []


# ---------------------------------------------------------------------------
# validate_fixes
# ---------------------------------------------------------------------------


class TestValidateFixes:
    @pytest.mark.asyncio
    async def test_resolved_finding(self, fix_gen, sample_findings, sample_files):
        """A fix that resolves a finding is marked as validated."""
        fix_results = [
            FixResult(
                path="app.py",
                original_content=sample_files[0].content,
                fixed_content="safe code",
                findings_addressed=["F-1"],
                description="Fixed SQL injection",
            ),
        ]

        request = ScanRequest(
            scan_id="test-scan",
            repository_name="test-repo",
            files=sample_files,
        )

        # Mock the validation scan — returns F-2 only (F-1 resolved)
        mock_response = ScanResponse(
            scan_id="test-scan-validation",
            status=ScanStatus.COMPLETED,
            findings=[sample_findings[1]],  # Only F-2 remains
            severity_counts=SeverityCounts(high=1, total=1),
            gate_passed=True,
        )

        with patch("src.agent.security_scanner.SecurityScanner") as MockScanner:
            mock_scanner_instance = MagicMock()
            mock_scanner_instance.scan = AsyncMock(return_value=mock_response)
            MockScanner.return_value = mock_scanner_instance

            report = await fix_gen.validate_fixes(
                fix_results=fix_results,
                original_request=request,
                original_findings=sample_findings,
            )

        assert "F-1" in report.resolved_findings
        assert "F-2" in report.persisting_findings
        assert report.new_findings == []
        assert report.files_validated == 1
        assert report.files_passed == 1
        assert fix_results[0].validated is True

    @pytest.mark.asyncio
    async def test_new_finding_fails_validation(self, fix_gen, sample_findings, sample_files):
        """A fix that introduces a new finding fails validation."""
        fix_results = [
            FixResult(
                path="app.py",
                original_content=sample_files[0].content,
                fixed_content="broken code",
                findings_addressed=["F-1"],
            ),
        ]

        request = ScanRequest(
            scan_id="test-scan",
            repository_name="test-repo",
            files=sample_files,
        )

        new_finding = FindingSummary(
            finding_id="F-3",
            severity=Severity.MEDIUM,
            cvss_score=5.0,
            title="New vulnerability",
            file_path="app.py",
            fix="Fix it",
        )

        # F-1 resolved but a new finding appeared on the same file
        mock_response = ScanResponse(
            scan_id="test-scan-validation",
            status=ScanStatus.COMPLETED,
            findings=[sample_findings[1], new_finding],
            severity_counts=SeverityCounts(high=1, medium=1, total=2),
            gate_passed=True,
        )

        with patch("src.agent.security_scanner.SecurityScanner") as MockScanner:
            mock_scanner_instance = MagicMock()
            mock_scanner_instance.scan = AsyncMock(return_value=mock_response)
            MockScanner.return_value = mock_scanner_instance

            report = await fix_gen.validate_fixes(
                fix_results=fix_results,
                original_request=request,
                original_findings=sample_findings,
            )

        assert "F-1" in report.resolved_findings
        assert len(report.new_findings) == 1
        assert report.new_findings[0].title == "New vulnerability"
        assert fix_results[0].validated is False  # new finding on same file
        assert report.files_passed == 0


# ---------------------------------------------------------------------------
# _generate_fix_for_file — prompt construction
# ---------------------------------------------------------------------------


class TestGenerateFixForFile:
    @pytest.mark.asyncio
    async def test_builds_prompt_with_findings(self, fix_gen, sample_findings):
        """The user message sent to the agent contains finding details."""
        captured_message = None

        async def mock_call_agent(msg):
            nonlocal captured_message
            captured_message = msg
            return "fixed code"

        fix_gen._call_agent = mock_call_agent

        await fix_gen._generate_fix_for_file(
            file_path="app.py",
            original_content="original code",
            findings=[sample_findings[0]],
        )

        assert captured_message is not None
        assert "F-1" in captured_message
        assert "SQL Injection" in captured_message
        assert "CWE-89" in captured_message
        assert "original code" in captured_message

    @pytest.mark.asyncio
    async def test_strips_fences_from_response(self, fix_gen, sample_findings):
        """Code fences in the LLM response are stripped."""
        fix_gen._call_agent = AsyncMock(
            return_value="```python\nimport os\nprint('fixed')\n```"
        )

        result = await fix_gen._generate_fix_for_file(
            file_path="app.py",
            original_content="original",
            findings=[sample_findings[0]],
        )

        assert "```" not in result
        assert "import os" in result


# ---------------------------------------------------------------------------
# DevOps client — new methods
# ---------------------------------------------------------------------------


class TestFindExistingFixPR:
    @pytest.mark.asyncio
    async def test_returns_none_without_pat(self):
        from src.agent.devops_client import DevOpsClient

        config = AgentConfig(
            azure_ai_project_endpoint="https://test.services.ai.azure.com/",
            azure_devops_org_url="https://dev.azure.com/myorg",
            azure_devops_pat="",
        )
        client = DevOpsClient(config)
        result = await client.find_existing_fix_pr("proj", "repo", "main")
        assert result is None

    @pytest.mark.asyncio
    async def test_finds_matching_pr(self):
        from src.agent.devops_client import DevOpsClient

        config = AgentConfig(
            azure_ai_project_endpoint="https://test.services.ai.azure.com/",
            azure_devops_org_url="https://dev.azure.com/myorg",
            azure_devops_pat="test-pat",
        )
        client = DevOpsClient(config)

        mock_response_data = {
            "value": [
                {
                    "pullRequestId": 42,
                    "sourceRefName": "refs/heads/fix/security-scan-20250101",
                    "labels": [
                        {"name": "security"},
                        {"name": "automated"},
                    ],
                    "url": "https://dev.azure.com/myorg/proj/_apis/git/pullrequests/42",
                },
            ],
        }

        with patch("httpx.AsyncClient") as MockClient:
            mock_instance = AsyncMock()
            mock_resp = MagicMock()
            mock_resp.json.return_value = mock_response_data
            mock_resp.raise_for_status = MagicMock()
            mock_instance.get = AsyncMock(return_value=mock_resp)
            mock_instance.__aenter__ = AsyncMock(return_value=mock_instance)
            mock_instance.__aexit__ = AsyncMock(return_value=False)
            MockClient.return_value = mock_instance

            result = await client.find_existing_fix_pr("proj", "repo", "main")

        assert result is not None
        assert result["pr_id"] == 42
        assert result["branch_name"] == "fix/security-scan-20250101"

    @pytest.mark.asyncio
    async def test_no_matching_pr_returns_none(self):
        from src.agent.devops_client import DevOpsClient

        config = AgentConfig(
            azure_ai_project_endpoint="https://test.services.ai.azure.com/",
            azure_devops_org_url="https://dev.azure.com/myorg",
            azure_devops_pat="test-pat",
        )
        client = DevOpsClient(config)

        mock_response_data = {
            "value": [
                {
                    "pullRequestId": 99,
                    "sourceRefName": "refs/heads/feature/other",
                    "labels": [{"name": "bugfix"}],
                    "url": "https://dev.azure.com/myorg/proj/_apis/git/pullrequests/99",
                },
            ],
        }

        with patch("httpx.AsyncClient") as MockClient:
            mock_instance = AsyncMock()
            mock_resp = MagicMock()
            mock_resp.json.return_value = mock_response_data
            mock_resp.raise_for_status = MagicMock()
            mock_instance.get = AsyncMock(return_value=mock_resp)
            mock_instance.__aenter__ = AsyncMock(return_value=mock_instance)
            mock_instance.__aexit__ = AsyncMock(return_value=False)
            MockClient.return_value = mock_instance

            result = await client.find_existing_fix_pr("proj", "repo", "main")

        assert result is None


class TestUpdateFixPR:
    @pytest.mark.asyncio
    async def test_no_fixes_returns_not_created(self):
        from src.agent.devops_client import DevOpsClient

        config = AgentConfig(
            azure_ai_project_endpoint="https://test.services.ai.azure.com/",
            azure_devops_org_url="https://dev.azure.com/myorg",
            azure_devops_pat="test-pat",
        )
        client = DevOpsClient(config)

        result = await client.update_fix_pr(
            project_name="proj",
            repository_id="repo",
            existing_pr={"pr_id": 1, "branch_name": "fix/test", "url": "http://test"},
            fixes=[],
            findings=[],
            severity_counts=SeverityCounts(),
        )
        assert result.created is False
        assert "No fixes" in result.message
