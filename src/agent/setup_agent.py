"""
setup_agent.py — One-time setup script to create or update the security
scanning agent in Azure AI Foundry.

This registers the agent inside the Foundry project so it runs natively
on the platform — no separate container or compute needed.

Usage:
    python -m src.agent.setup_agent [--update]

Environment variables required:
    AZURE_AI_PROJECT_ENDPOINT  — Foundry project endpoint URL
    MODEL_DEPLOYMENT_NAME      — Model deployment name (default: gpt-5.1-codex)
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from azure.ai.projects import AIProjectClient
from azure.ai.projects.models import PromptAgentDefinition
from azure.identity import DefaultAzureCredential

from .config import AgentConfig
from .prompt_loader import load_system_prompt

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger("setup-agent")

AGENT_NAME = "ai-code-scan-agent"


def get_agent_instructions() -> str:
    """Load the security audit system prompt as the agent's instructions."""
    base_prompt = load_system_prompt(version="v1.1")

    # Prepend agent-specific framing so the Foundry agent knows its role
    preamble = (
        "You are the AI Code Scan Agent — a Foundry-native security scanner.\n"
        "When users send you code files, perform a thorough security audit and "
        "return a structured report following the format below.\n"
        "Always include finding IDs (F-1, F-2, …), severity levels, CWE IDs, "
        "OWASP references, and actionable fix recommendations.\n\n"
    )
    return preamble + base_prompt


def create_or_update_agent(config: AgentConfig, update: bool = False) -> str:
    """
    Create or update the agent version in Azure AI Foundry.

    Args:
        config: Agent configuration.
        update: If True, creates a new version of the existing agent.

    Returns:
        The agent name.
    """
    credential = DefaultAzureCredential()
    client = AIProjectClient(
        endpoint=config.azure_ai_project_endpoint,
        credential=credential,
        allow_preview=True,
    )

    instructions = get_agent_instructions()
    logger.info("Agent instructions: %d characters", len(instructions))

    definition = PromptAgentDefinition(
        model=config.model_deployment_name,
        instructions=instructions,
    )

    if update:
        # Check if agent already exists
        try:
            existing = client.agents.get(agent_name=AGENT_NAME)
            logger.info("Updating existing agent: %s", AGENT_NAME)
        except Exception:
            logger.info("No existing agent '%s' found — creating new one", AGENT_NAME)

    # Create a new version of the agent (works for both new and existing agents)
    version = client.agents.create_version(
        agent_name=AGENT_NAME,
        definition=definition,
        description="Security scanning agent for CI/CD pipelines",
    )
    logger.info(
        "Agent version created: name=%s, version=%s",
        AGENT_NAME,
        version.version,
    )
    return AGENT_NAME


def main() -> None:
    parser = argparse.ArgumentParser(description="Create or update the Foundry agent")
    parser.add_argument(
        "--update", action="store_true",
        help="Update an existing agent instead of creating a new one",
    )
    args = parser.parse_args()

    config = AgentConfig.from_env()
    if not config.azure_ai_project_endpoint:
        logger.error("AZURE_AI_PROJECT_ENDPOINT is required")
        sys.exit(1)

    agent_name = create_or_update_agent(config, update=args.update)

    # Write agent name to .foundry/agent-name for other scripts to reference
    agent_name_path = Path(__file__).resolve().parent.parent.parent / ".foundry" / "agent-name"
    agent_name_path.parent.mkdir(parents=True, exist_ok=True)
    agent_name_path.write_text(agent_name)
    logger.info("Agent name written to %s", agent_name_path)

    # Also print as JSON for pipeline consumption
    print(json.dumps({"agent_name": agent_name}))


if __name__ == "__main__":
    main()
