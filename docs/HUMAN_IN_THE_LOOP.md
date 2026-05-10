# Human-in-the-Loop Controls

## Design Philosophy

The AI Code Scan Agent is designed with a fundamental principle: **the agent suggests, humans decide**. No code changes are applied automatically. Every suggested fix requires explicit human review and approval before it can be merged.

## How It Works

### 1. Scan Phase (Automated)

When a developer creates or updates a pull request, the pipeline:
- Sends the changed files to the agent for analysis
- The agent returns a structured security report
- A summary is posted as a comment on the PR
- The pipeline passes or fails based on the severity gate

**No code is changed during this phase.**

### 2. Fix Suggestion Phase (Automated, Guarded)

If the scan detects fixable vulnerabilities and `CREATE_FIX_PR` is enabled:

1. The agent creates a new branch: `fix/security-scan-<timestamp>`
2. Suggested fixes are committed to this branch
3. A **new pull request** is opened from the fix branch → the developer's source branch
4. The fix PR includes:
   - `security` and `automated` labels
   - A description listing all addressed vulnerabilities
   - A prominent warning: "Please review all changes carefully before merging"

### 3. Human Review Phase (Manual)

The fix PR:
- **Does NOT auto-complete** — the `autoCompleteSetBy` property is never set
- Requires the same review and approval process as any other PR
- Can be modified by the developer before merging
- Can be closed without merging if the fixes are not appropriate

### 4. Merge Phase (Manual)

Only after a human reviewer approves the fix PR can it be merged. Standard branch policies apply:
- Required reviewers
- Build validation
- Work item linking
- Comment resolution

## Controls Summary

| Action | Automated? | Human Required? |
|--------|-----------|-----------------|
| Code scanning | ✅ Yes | ❌ No |
| Report generation | ✅ Yes | ❌ No |
| Report commit to `.security-reports/` | ✅ Yes | ❌ No |
| PR comment | ✅ Yes | ❌ No |
| Work item creation (per finding) | ✅ Yes | ❌ No |
| Pipeline gate (pass/fail) | ✅ Yes | ❌ No |
| Fix branch creation | ✅ Yes | ❌ No |
| Fix PR creation | ✅ Yes | ❌ No |
| Fix PR review | ❌ No | ✅ Yes |
| Fix PR approval | ❌ No | ✅ Yes |
| Fix PR merge | ❌ No | ✅ Yes |
| Direct commit to dev branch | ❌ Never | N/A |

## Configuration

### Disabling Fix PRs

Set `CREATE_FIX_PR=false` in the agent configuration or pass `createFixPR: false` in the pipeline template. The agent will still scan and report but won't create fix branches.

### Severity Gate

The `SEVERITY_GATE` setting controls which severity levels block the pipeline:
- `Critical` — only block on critical findings
- `High` — block on critical or high findings (default)
- `Medium` — block on critical, high, or medium findings
- `Low` — block on any finding

### PAT Permissions

The Azure DevOps PAT needs:
- **Code**: Read & Write (for branch creation and commits)
- **Pull Requests**: Read & Write (for PR creation and comments)
- **Work Items**: Read, Write & Manage (for work item creation)

Use the principle of least privilege — scope the PAT to only the required permissions.
