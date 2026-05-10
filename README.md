# AI Code Scan Agent

An AI-powered security code scanning agent built on **Azure AI Foundry**, using **GPT-5.1-Codex** to detect vulnerabilities in pull requests and optionally create fix PRs for human review.

Designed to integrate into **Azure DevOps** CI/CD pipelines as a reusable template, providing automated security auditing with human-in-the-loop controls.

## Architecture

```
Azure DevOps Pipeline          AI Code Scan Agent (Foundry)         Azure AI
┌──────────────────┐          ┌────────────────────────────┐       ┌──────────┐
│ PR created/      │  POST    │ /responses endpoint        │       │ GPT-5.1  │
│ updated          │─────────→│   ┌─────────────────────┐  │──────→│ Codex    │
│                  │          │   │ SecurityScanner      │  │←──────│          │
│ Pipeline runs    │          │   │ - filter files       │  │       └──────────┘
│ security-scan    │←─────────│   │ - chunk & send to LLM│  │
│ template         │  Report  │   │ - parse findings     │  │
│                  │          │   │ - evaluate gate      │  │
│ Gate pass/fail   │          │   └─────────────────────┘  │
│ PR comment       │          │                            │
│ Fix PR (optional)│          │   DevOpsClient             │
│ Work items       │          │   - create fix branch      │
│ Report commit    │          │   - open fix PR            │
└──────────────────┘          │   - post PR comment        │
                              │   - create work items      │
                              └────────────────────────────┘
```

## Features

- **Automated Security Scanning**: Detects OWASP Top 10 vulnerabilities, CWE-classified issues, hardcoded secrets, cryptographic failures, and more
- **Azure DevOps Integration**: Reusable pipeline template triggered on pull requests
- **Severity Gate**: Blocks PR merge when Critical/High findings are detected
- **Work Item Creation**: Automatically creates an Issue work item per finding on your team board, with comprehensive descriptions, proposed code fixes, and severity-mapped priorities
- **Report Commit**: Commits `SECURITY_AUDIT.md` and `scan-response.json` to the PR branch under `.security-reports/`
- **Bot Loop Prevention**: Detects its own commits and report-only diffs to avoid infinite pipeline re-triggers
- **Human-in-the-Loop Fix PRs**: Creates a separate fix branch and PR that requires human review and approval
- **PR Comments**: Posts scan summaries directly on the original PR
- **Multi-Language Support**: Python, JavaScript, TypeScript, C#, Java, Go, Rust, and more
- **Large Repository Support**: Automatically chunks large codebases across multiple LLM calls

## Prerequisites

- **Azure Subscription** with access to UK South region
- **Azure CLI** v2.60+ with Bicep installed
- **Docker** (for local development)
- **Azure DevOps** organisation and project
- **GPT-5.1-Codex** available via Azure OpenAI in UK South

## Quick Start

### 1. Deploy Infrastructure

```bash
# Login to Azure
az login

# Deploy all infrastructure (Resource Group, AI Foundry, ACR, Model)
cd infra
chmod +x deploy.sh
./deploy.sh

# Optional: preview changes first
./deploy.sh --what-if
```

This creates:
- Resource Group in UK South
- AI Services account + Foundry project
- Azure Container Registry (ABAC mode)
- Managed identity with RBAC assignments
- GPT-5.1-Codex model deployment
- Application Insights for telemetry

### 2. Build and Push the Agent Container

```bash
# Source the generated .env file
source infra/.env.deploy

# Build and push to ACR
az acr build \
  --registry "$ACR_NAME" \
  --image ai-code-scan-agent:latest \
  --platform linux/amd64 \
  --file Dockerfile .
```

### 3. Integrate with Your Pipeline

Add the security scan template to your Azure DevOps pipeline:

```yaml
resources:
  repositories:
    - repository: security-scan
      type: git
      name: YourProject/ai-code-scan-agent

stages:
  - template: templates/security-scan-template.yml@security-scan
    parameters:
      serviceConnection: 'my-azure-service-connection'
      projectEndpoint: $(PROJECT_ENDPOINT)
      agentName: $(AGENT_NAME)
      severityGate: 'High'
      azureDevOpsAreaPath: 'YourProject\YourTeam'
```

See [examples/azure-pipelines.yml](examples/azure-pipelines.yml) for a full example.

## Configuration

All configuration is via environment variables:

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AZURE_AI_PROJECT_ENDPOINT` | Yes | — | Foundry project endpoint URL |
| `MODEL_DEPLOYMENT_NAME` | No | `gpt-5.1-codex` | Model deployment name |
| `AZURE_DEVOPS_ORG_URL` | No | — | DevOps org URL for fix PRs and work items |
| `AZURE_DEVOPS_PAT` | No | — | PAT for DevOps API access |
| `AZURE_DEVOPS_AREA_PATH` | No | — | Area path for work item creation (e.g. `Project\Team`) |
| `CREATE_FIX_PR` | No | `true` | Create fix branches/PRs |
| `SEVERITY_GATE` | No | `High` | Gate threshold (Critical/High/Medium/Low) |
| `MAX_FILE_SIZE_KB` | No | `500` | Max file size to scan |
| `SCAN_TIMEOUT_SECONDS` | No | `600` | Scan timeout |
| `PORT` | No | `8088` | HTTP server port |

## Human-in-the-Loop Workflow

The agent **never** commits directly to developer branches. When it detects fixable vulnerabilities:

1. Creates a `fix/security-scan-<timestamp>` branch from the PR source
2. Commits suggested fixes to the fix branch
3. Opens a PR from fix branch → source branch with `security` and `automated` labels
4. **Does NOT auto-complete** — requires human review and approval
5. Posts a scan summary comment on the original PR

See [docs/HUMAN_IN_THE_LOOP.md](docs/HUMAN_IN_THE_LOOP.md) for details, and [docs/LIFECYCLE_SOP.md](docs/LIFECYCLE_SOP.md) for a non-technical walkthrough of the full end-to-end lifecycle.

## Work Item Creation

When `AZURE_DEVOPS_AREA_PATH` is configured, the agent creates an Issue work item for every finding on the specified team board.

Each work item includes:
- **Title**: Severity badge, finding ID, and vulnerability name
- **Priority**: Mapped from severity — Critical → 1, High → 2, Medium → 3, Low → 4
- **Description**: What's wrong, attacker scenario, CVSS score, CWE/OWASP classification, file path and line number
- **Proposed code fix**: The specific fix suggested by the agent, with code examples
- **Tags**: `security`, severity level, CWE ID, `automated`
- **Area path**: Routed to the configured team board

## Pipeline Behaviour

The pipeline template includes safeguards to prevent infinite loops:

- **Bot commit detection**: If the latest commit on the PR source branch is from `security-scan@pipeline.local`, the scan is skipped
- **Report-only diff detection**: If all changed files are in `.security-reports/`, the scan is skipped
- **`[skip ci]` marker**: Report commits include `[skip ci]` in the commit message (effective for CI triggers, not build validation policies)
- **Report artifacts**: `SECURITY_AUDIT.md` and `scan-response.json` are committed to `.security-reports/` on the PR branch and published as pipeline artifacts

## Project Structure

```
├── infra/                          # Bicep IaC for Azure resources
│   ├── main.bicep                  # Orchestrator (subscription-scope)
│   ├── main.bicepparam             # Default parameters
│   ├── deploy.sh                   # Deployment automation script
│   └── modules/                    # Bicep modules
│       ├── foundry.bicep           # AI Services + Foundry project
│       ├── acr.bicep               # Container Registry
│       ├── identity.bicep          # Managed identity + RBAC
│       └── model-deployment.bicep  # GPT-5.1-Codex deployment
├── src/
│   ├── agent/                      # Agent Python package
│   │   ├── main.py                 # CLI entrypoint (scan workflow)
│   │   ├── config.py               # Environment configuration
│   │   ├── models.py               # Pydantic request/response schemas
│   │   ├── prompt_loader.py        # System prompt loading + context injection
│   │   ├── security_scanner.py     # Core scanning engine
│   │   └── devops_client.py        # Azure DevOps REST API client (PRs, comments, work items)
│   └── prompts/
│       └── security_audit_v1.1.txt # System prompt for security auditing
├── templates/
│   └── security-scan-template.yml  # Reusable pipeline template
├── pipelines/
│   └── deploy-agent.yml            # Agent CI/CD pipeline
├── examples/
│   └── azure-pipelines.yml         # Consumer integration example
├── tests/
│   ├── unit/                       # Unit tests (pytest)
│   ├── integration/                # Integration tests (require running agent)
│   └── test_data/                  # Synthetic vulnerable code samples
│       ├── python/                 # 8 vulnerable Python files
│       ├── javascript/             # 8 vulnerable JS/TS files
│       └── expected_findings.json  # Expected CWEs and severities
├── docs/                           # Documentation
├── Dockerfile                      # Multi-stage container build
├── docker-compose.yml              # Local development
├── agent.yaml                      # Foundry agent manifest
└── requirements.txt                # Python dependencies
```

## Testing

```bash
# Install dev dependencies
pip install -r requirements.txt -r requirements-dev.txt

# Run unit tests
pytest tests/unit/ -v

# Run with coverage
pytest tests/unit/ --cov=src --cov-report=term

# Run integration tests (requires running agent)
AGENT_ENDPOINT=http://localhost:8088 pytest -m integration tests/integration/ -v
```

## Local Development

```bash
# Copy environment template
cp .env.example .env
# Edit .env with your values

# Run with Docker Compose
docker-compose up --build

# Or run directly
pip install -r requirements.txt
python -m src.agent.main
```

## Licence

MIT — see [LICENSE](LICENSE).
