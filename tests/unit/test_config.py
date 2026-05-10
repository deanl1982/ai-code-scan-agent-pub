"""Unit tests for src.agent.config — AgentConfig."""

import os
import pytest

from src.agent.config import AgentConfig


class TestAgentConfigFromEnv:
    """Tests for AgentConfig.from_env()."""

    def _base_env(self) -> dict[str, str]:
        """Minimal valid environment variables."""
        return {
            "AZURE_AI_PROJECT_ENDPOINT": "https://test.cognitiveservices.azure.com/",
        }

    def test_minimal_valid_config(self, monkeypatch):
        """from_env succeeds with only required variables."""
        for k, v in self._base_env().items():
            monkeypatch.setenv(k, v)
        cfg = AgentConfig.from_env()
        assert cfg.azure_ai_project_endpoint == "https://test.cognitiveservices.azure.com/"
        assert cfg.model_deployment_name == "gpt-5.1-codex"
        assert cfg.agent_name == "ai-code-scan-agent"

    def test_missing_required_raises(self, monkeypatch):
        """from_env raises ValueError when AZURE_AI_PROJECT_ENDPOINT is missing."""
        monkeypatch.delenv("AZURE_AI_PROJECT_ENDPOINT", raising=False)
        with pytest.raises(ValueError, match="AZURE_AI_PROJECT_ENDPOINT"):
            AgentConfig.from_env()

    def test_all_optional_overrides(self, monkeypatch):
        """All optional env vars are respected."""
        env = {
            **self._base_env(),
            "MODEL_DEPLOYMENT_NAME": "my-model",
            "AZURE_DEVOPS_ORG_URL": "https://dev.azure.com/myorg",
            "AZURE_DEVOPS_PAT": "secret-pat",
            "AGENT_NAME": "my-custom-agent",
            "CREATE_FIX_PR": "false",
            "SEVERITY_GATE": "Critical",
            "MAX_FILE_SIZE_KB": "1024",
            "SCAN_TIMEOUT_SECONDS": "120",
            "APPLICATIONINSIGHTS_CONNECTION_STRING": "InstrumentationKey=abc",
        }
        for k, v in env.items():
            monkeypatch.setenv(k, v)

        cfg = AgentConfig.from_env()
        assert cfg.model_deployment_name == "my-model"
        assert cfg.azure_devops_org_url == "https://dev.azure.com/myorg"
        assert cfg.azure_devops_pat == "secret-pat"
        assert cfg.agent_name == "my-custom-agent"
        assert cfg.create_fix_pr is False
        assert cfg.severity_gate == "Critical"
        assert cfg.max_file_size_kb == 1024
        assert cfg.scan_timeout_seconds == 120

    def test_boolean_parsing_variants(self, monkeypatch):
        """Boolean env vars accept true/false, 1/0, yes/no."""
        for k, v in self._base_env().items():
            monkeypatch.setenv(k, v)

        for truthy in ("true", "True", "TRUE", "1", "yes", "YES"):
            monkeypatch.setenv("CREATE_FIX_PR", truthy)
            assert AgentConfig.from_env().create_fix_pr is True

        for falsy in ("false", "False", "0", "no"):
            monkeypatch.setenv("CREATE_FIX_PR", falsy)
            assert AgentConfig.from_env().create_fix_pr is False

    def test_invalid_severity_gate(self, monkeypatch):
        """Invalid SEVERITY_GATE value raises ValueError."""
        for k, v in self._base_env().items():
            monkeypatch.setenv(k, v)
        monkeypatch.setenv("SEVERITY_GATE", "Extreme")
        with pytest.raises(ValueError, match="SEVERITY_GATE"):
            AgentConfig.from_env()

    def test_defaults_when_env_empty(self, monkeypatch):
        """Defaults are used when optional env vars are set but empty."""
        for k, v in self._base_env().items():
            monkeypatch.setenv(k, v)
        monkeypatch.setenv("MAX_FILE_SIZE_KB", "")
        cfg = AgentConfig.from_env()
        assert cfg.max_file_size_kb == 500
