# Architecture

## Overview

The AI Code Scan Agent is a Python application that runs natively inside Azure AI Foundry as a prompt agent. It uses GPT-5.1-Codex to perform security audits of source code submitted through Azure DevOps pipelines. The pipeline calls the agent's CLI directly via an `AzureCLI` task — no container deployment or HTTP server required.

## Components

### 1. Azure Infrastructure (Bicep)

Deployed at subscription scope to UK South:

- **AI Services Account** (`Microsoft.CognitiveServices/accounts`, kind `AIServices`, SKU S0): The base AI account required for Foundry projects
- **Foundry Project** (child of AI Services): Workspace for agent deployment, model inference, and evaluation
- **Azure Container Registry** (Standard, ABAC mode): Stores the agent container image; ABAC enables repository-scoped RBAC rather than registry-wide AcrPull
- **User-Assigned Managed Identity**: Used by the Foundry runtime to pull container images and call AI Services
- **Model Deployment** (GPT-5.1-Codex): Model deployment under the Foundry project
- **Application Insights + Log Analytics**: Telemetry and tracing

### 2. Agent Application (Python)

```
src/agent/
├── main.py              → CLI entrypoint, scan workflow orchestration
├── config.py            → AgentConfig dataclass, loads from env vars
├── models.py            → Pydantic schemas (ScanRequest, ScanResponse, FindingSummary, etc.)
├── prompt_loader.py     → Loads system prompt, injects repo context
├── security_scanner.py  → Core scan engine (filter, chunk, LLM call, parse)
└── devops_client.py     → Azure DevOps REST API (branches, PRs, comments, work items)
```

The agent uses the `azure-ai-projects` SDK to interact with the Foundry agent:
- `AIProjectClient.get_openai_client(agent_name=...)` returns a scoped OpenAI client
- `client.responses.create(model=..., input=...)` sends code to the agent and receives the audit report
- The response is parsed for structured findings (via a `STRUCTURED_FINDINGS` JSON block) and used for gating, work item creation, and PR comments

### 3. Pipeline Integration

The reusable template (`templates/security-scan-template.yml`) is consumed by any Azure DevOps repository:

1. **Trigger**: PR creation/update to protected branches
2. **Bot Detection**: Skip scan if latest source branch commit is from the bot or all changes are in `.security-reports/`
3. **Collect**: Git diff to identify changed files, filter by extension and size
4. **Package**: Build JSON payload with file paths + content
5. **Scan**: Run `python -m src.agent.main` via `AzureCLI` task (authenticated by service connection)
6. **Report**: Publish `SECURITY_AUDIT.md` and `scan-response.json` as pipeline artifacts
7. **Commit**: Push reports to `.security-reports/` on the PR source branch
8. **Work Items**: Create Issue work items per finding on the configured team board
9. **Comment**: Post summary on the PR
10. **Gate**: Fail the pipeline if findings exceed severity threshold

## Data Flow

```
Developer → PR → Pipeline → Agent CLI → GPT-5.1-Codex → Findings
                    ↓                                         ↓
               PR Comment ← Agent ← Structured Report ←──────┘
                    ↓                       ↓
              Fix Branch + Fix PR      Work Items on
              (optional, human review) Team Board
                    ↓
              Report committed to
              .security-reports/
```

## Security Model

- Authentication to Azure AI uses **DefaultAzureCredential** (service connection in pipelines, CLI in dev)
- Azure DevOps operations use a **PAT** scoped to Code (Read & Write), Pull Requests (Read & Write), and Work Items (Read, Write & Manage)
- The agent **never auto-completes** fix PRs — all changes require human approval
- Bot loop prevention ensures the pipeline does not re-trigger itself on report commits
- Work items are created with the `automated` tag for traceability
