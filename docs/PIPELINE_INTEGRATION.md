# Pipeline Integration Guide

## Overview

The AI Code Scan Agent provides a reusable Azure DevOps pipeline template that can be added to any repository to enable automated security scanning on pull requests. The agent runs natively inside Azure AI Foundry — the pipeline installs the Python SDK and calls the scan CLI directly via an `AzureCLI` task.

## Setup

### Step 1: Create a Service Connection

1. In Azure DevOps, go to **Project Settings** → **Service connections**
2. Create a new **Azure Resource Manager** service connection (service principal)
3. Grant it the **Azure AI Developer** role on the Foundry project resource
4. Note the service connection name for use in the pipeline YAML

### Step 2: Push the Agent Repository to Azure DevOps

The `ai-code-scan-agent` repository must be accessible as a Git resource in the same ADO project (or a referenced project).

### Step 3: Reference the Template Repository

Add the ai-code-scan-agent repository as a resource in your pipeline:

```yaml
resources:
  repositories:
    - repository: security-scan
      type: git
      name: YourProject/ai-code-scan-agent
      ref: refs/heads/main
```

### Step 4: Include the Template

Add the security scan stage to your pipeline:

```yaml
stages:
  - template: templates/security-scan-template.yml@security-scan
    parameters:
      serviceConnection: 'my-azure-service-connection'
      projectEndpoint: 'https://your-project.services.ai.azure.com/api/projects/your-project'
      agentName: 'ai-code-scan-agent'
      severityGate: 'High'
      azureDevOpsAreaPath: 'YourProject\YourTeam'
```

## Template Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `serviceConnection` | string | *required* | Azure service connection name (for `AzureCLI` task) |
| `projectEndpoint` | string | *required* | Azure AI Foundry project endpoint URL |
| `agentName` | string | *required* | Foundry agent name |
| `severityGate` | string | `High` | Minimum severity to block (Critical/High/Medium/Low) |
| `maxFileSizeKB` | number | `500` | Max file size to scan (KB) |
| `azureDevOpsPAT` | string | `''` | PAT for PR comments and work item creation |
| `azureDevOpsAreaPath` | string | `''` | Area path for work item creation (e.g. `Project\Team`) |
| `includeExtensions` | string | `.py,.js,.ts,...` | File extensions to scan |
| `excludePaths` | string | `node_modules/,...` | Paths to exclude |
| `pool` | string | `ubuntu-latest` | Agent pool |
| `pythonVersion` | string | `3.12` | Python version |

## Pipeline Behaviour

### On PR Creation/Update

1. The template stage only runs when `Build.Reason == 'PullRequest'`
2. It diffs the PR source branch against the target to find changed files
3. Files are filtered by extension, size, and exclude paths
4. If no scannable files exist, the stage is skipped (green)
5. Otherwise, files are packaged as JSON and sent to the agent CLI

### Bot Loop Prevention

The pipeline includes safeguards to prevent infinite re-triggers:

- **Bot commit detection**: Checks if the latest commit on the source branch is from `security-scan@pipeline.local` — if so, the scan is skipped
- **Report-only diff detection**: If all changed files are in `.security-reports/`, the scan is skipped
- **`[skip ci]` marker**: Report commits use `[skip ci]` in the commit message

### Report Commit

After scanning, the pipeline commits `SECURITY_AUDIT.md` and `scan-response.json` to the `.security-reports/` directory on the PR source branch. This provides an in-repo record of every scan.

### Work Item Creation

When `azureDevOpsAreaPath` is set and a PAT is provided, the pipeline creates an Issue work item for each finding on the specified team board. Each work item includes:
- Full finding details (severity, CVSS, CWE, OWASP, file path)
- Proposed code fix from the agent
- Priority mapped from severity (Critical=1, High=2, Medium=3, Low=4)

### Gate Behaviour

- **Pass**: No findings at or above the severity threshold → pipeline continues
- **Fail**: Findings detected at or above threshold → pipeline fails with error

### Artifacts

The `SecurityScanReport` artifact contains:
- `SECURITY_AUDIT.md` — full markdown audit report
- `scan-response.json` — structured JSON with findings, severity counts, and gate result

These are downloadable from the pipeline run in Azure DevOps.

## Running in Parallel

The security scan stage has no dependencies by default, so it can run in parallel with your build stage:

```yaml
stages:
  - stage: Build
    ...

  - template: templates/security-scan-template.yml@security-scan
    parameters:
      serviceConnection: 'my-azure-service-connection'
      projectEndpoint: $(PROJECT_ENDPOINT)
      agentName: $(AGENT_NAME)

  - stage: Deploy
    dependsOn:
      - Build
      - SecurityScan  # Wait for both
```
