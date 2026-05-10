"""
config.py — Environment variable configuration for the AI Code Scan Agent.

Loads all required and optional configuration from environment variables,
with sensible defaults where appropriate. Uses Pydantic settings for
validation so the agent fails fast on startup if critical config is missing.
"""

import os
from dataclasses import dataclass, field


@dataclass
class AgentConfig:
    """
    Configuration for the AI Code Scan Agent, loaded from environment variables.

    Required variables will cause a startup error if missing.
    Optional variables have sensible defaults documented inline.
    """

    # -----------------------------------------------------------------------
    # Azure AI Foundry — required for model inference
    # -----------------------------------------------------------------------

    # The endpoint URL of the Azure AI Foundry project
    # Example: https://my-project.cognitiveservices.azure.com/
    azure_ai_project_endpoint: str = ""

    # The deployment name for the GPT-5.1-Codex model
    # Must match the deployment created in the Foundry project
    model_deployment_name: str = "gpt-5.1-codex"

    # -----------------------------------------------------------------------
    # Azure DevOps — required for branch/PR creation
    # -----------------------------------------------------------------------

    # The base URL of the Azure DevOps organisation
    # Example: https://dev.azure.com/myorg
    azure_devops_org_url: str = ""

    # Personal Access Token for Azure DevOps REST API calls.
    # Needs: Code (Read & Write), Pull Requests (Read & Write)
    # In production, prefer managed identity over PAT.
    azure_devops_pat: str = ""

    # -----------------------------------------------------------------------
    # Foundry Agent — required for agent-based scanning
    # -----------------------------------------------------------------------

    # The Foundry agent name (set after running setup_agent.py)
    # Can also be loaded from .foundry/agent-name file
    agent_name: str = "ai-code-scan-agent"

    # -----------------------------------------------------------------------
    # Agent behaviour — optional with defaults
    # -----------------------------------------------------------------------

    # Whether to create a fix branch and pull request with suggested fixes
    create_fix_pr: bool = True

    # Minimum severity level that will cause the pipeline to fail.
    # One of: Critical, High, Medium, Low
    severity_gate: str = "High"

    # Maximum file size in KB to include in the scan.
    # Files larger than this are skipped to stay within context limits.
    max_file_size_kb: int = 500

    # Overall timeout for a single scan operation, in seconds.
    scan_timeout_seconds: int = 600

    # Azure DevOps area path for work item creation (team board)
    azure_devops_area_path: str = ""

    # -----------------------------------------------------------------------
    # Observability
    # -----------------------------------------------------------------------

    # Application Insights connection string for tracing/telemetry
    applicationinsights_connection_string: str = ""

    @classmethod
    def from_env(cls) -> "AgentConfig":
        """
        Create an AgentConfig instance from environment variables.

        Environment variable names are the UPPER_CASE version of the field names.
        Boolean values accept: true/false, 1/0, yes/no (case-insensitive).

        Raises:
            ValueError: If required configuration is missing.
        """
        def get_bool(key: str, default: bool) -> bool:
            """Parse a boolean environment variable."""
            val = os.environ.get(key, "").strip().lower()
            if not val:
                return default
            return val in ("true", "1", "yes")

        def get_int(key: str, default: int) -> int:
            """Parse an integer environment variable."""
            val = os.environ.get(key, "").strip()
            if not val:
                return default
            return int(val)

        config = cls(
            azure_ai_project_endpoint=os.environ.get("AZURE_AI_PROJECT_ENDPOINT", ""),
            model_deployment_name=os.environ.get("MODEL_DEPLOYMENT_NAME", "gpt-5.1-codex"),
            agent_name=os.environ.get("AGENT_NAME", "ai-code-scan-agent"),
            azure_devops_org_url=os.environ.get("AZURE_DEVOPS_ORG_URL", ""),
            azure_devops_pat=os.environ.get("AZURE_DEVOPS_PAT", ""),
            create_fix_pr=get_bool("CREATE_FIX_PR", True),
            severity_gate=os.environ.get("SEVERITY_GATE", "High"),
            max_file_size_kb=get_int("MAX_FILE_SIZE_KB", 500),
            scan_timeout_seconds=get_int("SCAN_TIMEOUT_SECONDS", 600),
            applicationinsights_connection_string=os.environ.get(
                "APPLICATIONINSIGHTS_CONNECTION_STRING", ""
            ),
            azure_devops_area_path=os.environ.get("AZURE_DEVOPS_AREA_PATH", ""),
        )

        # Load agent_name from file if not set via env var
        if not os.environ.get("AGENT_NAME"):
            agent_name_path = os.path.join(
                os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                ".foundry", "agent-name",
            )
            if os.path.isfile(agent_name_path):
                config.agent_name = open(agent_name_path).read().strip()

        # Validate required fields
        missing = []
        if not config.azure_ai_project_endpoint:
            missing.append("AZURE_AI_PROJECT_ENDPOINT")

        if missing:
            raise ValueError(
                f"Missing required environment variables: {', '.join(missing)}. "
                "See .env.example for the full list of configuration options."
            )

        # Validate severity gate value
        valid_severities = {"Critical", "High", "Medium", "Low"}
        if config.severity_gate not in valid_severities:
            raise ValueError(
                f"SEVERITY_GATE must be one of {valid_severities}, "
                f"got '{config.severity_gate}'"
            )

        return config
