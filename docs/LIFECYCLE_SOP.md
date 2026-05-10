# AI Code Scan Agent — Lifecycle Standard Operating Procedure

## Purpose

This document describes, in plain language, how the AI Code Scan Agent protects your codebase from security vulnerabilities — from the moment a developer proposes a code change, through automated scanning and fix generation, to a fully clean and approved codebase.

No technical background is required. If you can follow a flowchart, you can follow this.

---

## The Big Picture

When a developer writes new code and asks for it to be added to the main codebase (a "pull request"), the AI agent automatically:

1. **Reads** the code and looks for security problems
2. **Reports** what it found, in language both developers and stakeholders can understand
3. **Suggests fixes** by writing corrected code
4. **Verifies its own work** by re-scanning the corrected code
5. **Presents the fix** for a human to review and approve
6. **Closes the loop** by automatically resolving work items once their findings are confirmed fixed

No code is ever changed without a human saying "yes."

---

## Lifecycle Walkthrough

### Stage 1 — Developer Opens a Pull Request

A developer finishes writing or changing code and submits a **pull request** (PR). Think of a pull request as a formal proposal: "I'd like to add these changes to the shared codebase — please review."

The moment the pull request is created, the automated security scan begins. No one needs to press a button or remember to run anything — it happens automatically.

---

### Stage 2 — The Agent Scans the Code

The AI agent receives the changed files and performs a thorough security audit. It checks for problems such as:

- **Injection attacks** — code that could let an attacker run malicious commands
- **Hardcoded secrets** — passwords or API keys accidentally left in the source code
- **Broken access controls** — code that doesn't properly verify who is allowed to do what
- **Insecure data handling** — sensitive information stored or transmitted without protection

The scan typically completes in under 60 seconds.

---

### Stage 3 — The Agent Delivers Its Report

Once the scan finishes, three things happen simultaneously:

#### A. Pull Request Comment

A summary is posted directly on the developer's pull request. Everyone involved can see the results without opening a separate tool. The comment includes:

- Total number of findings
- A breakdown by severity (Critical, High, Medium, Low)
- A brief description of each issue

#### B. Detailed Audit Report

A full report is saved alongside the code. This includes an executive summary, a description of the methodology used, and a detailed write-up of every finding — including what the risk is, where it is, and how to fix it.

#### C. Work Items on the Team Board

Each finding is automatically created as a tracked work item (like a task or ticket) on the team's planning board. Each work item is tagged `security` and `automated` so the agent can manage their lifecycle. This means:

- Nothing gets lost or forgotten
- Each issue can be assigned to someone
- Progress is visible to everyone on the team
- The work items link back to the pipeline run for full traceability
- When a finding is later resolved, the agent automatically closes its work item (see Stage 9)

---

### Stage 4 — The Severity Gate

The pipeline applies a **severity gate** — a quality checkpoint. If any finding meets or exceeds the configured severity threshold (for example, "High"), the pipeline blocks the pull request from being merged.

This means code with known serious security issues **cannot** be added to the main codebase until those issues are resolved. The gate acts as an automated quality bar.

| Gate Setting | Blocks On |
|---|---|
| Critical | Only critical findings |
| High | Critical or high findings |
| Medium | Critical, high, or medium findings |
| Low | Any finding at all |

---

### Stage 5 — The Agent Generates Fixes

This is where the agent goes beyond reporting. Rather than simply telling the developer "you have a problem," it writes corrected code that addresses each finding.

The agent:

1. Groups the findings by file
2. Reads the original source code
3. Generates a corrected version that resolves the identified vulnerabilities
4. Makes the **minimum changes necessary** — it doesn't rewrite the whole file, just fixes the security issues

---

### Stage 6 — The Agent Validates Its Own Fixes

Before presenting its work, the agent checks itself. It runs a **second scan** on the corrected code to confirm that:

- The original vulnerabilities are actually resolved
- No new vulnerabilities were accidentally introduced
- The fix is genuinely clean

This self-validation step is critical. It means the developer receives fixes that have already been tested, not just guesses.

---

### Stage 7 — The Agent Creates a Fix Pull Request

If validation passes, the agent opens a **new pull request** containing the corrected code. This fix PR:

- Targets the developer's branch (not the main codebase directly)
- Includes a clear description of every vulnerability it addresses
- Shows the validation results (e.g., "3 findings resolved, 0 remaining")
- Is clearly labelled as an automated suggestion
- Carries a prominent reminder: **"Please review all changes carefully before merging"**

The fix PR does **not** merge itself. It sits and waits for a human.

---

### Stage 8 — Human Review

A team member reviews the suggested fixes, just as they would review any other code change. They can:

- **Approve and merge** the fix as-is
- **Modify** the fix before merging (if they want to adjust the approach)
- **Reject** the fix entirely and write their own solution

This is the most important stage. The AI provides the suggestion; a qualified person makes the decision.

---

### Stage 9 — The Cycle Completes

When the fix PR is merged back into the developer's branch, something elegant happens: **the scan runs again automatically**.

This second scan confirms that the merged code is clean. Because the agent already validated the fixes in Stage 6, this scan is expected to find **zero issues**. When it does:

- The severity gate **passes**
- The pull request gets a green status
- The developer's original pull request can now be approved and merged into the main codebase

#### Automatic Work Item Resolution

At the end of every scan, the agent compares the current findings against open work items on the team board. Any work item whose finding **no longer appears** in the scan results is automatically closed, with a comment recording which scan and pipeline run verified the fix.

This means the team board stays accurate without anyone needing to manually close tickets:

- When the re-scan finds zero issues, **all** previously opened work items are closed
- If only some findings are fixed (e.g., a developer manually fixes one issue before the fix PR), only those resolved items are closed — the rest remain open
- Each closed work item includes a traceable link back to the scan that confirmed the resolution

The code is clean, the board is clean, and the cycle is complete.

---

## The Full Lifecycle — Visual Summary

```
Developer opens a Pull Request
         │
         ▼
┌─────────────────────┐
│  Stage 2: AI Scan   │ ◄── Automated, ~60 seconds
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐     ┌──────────────────┐
│  Stage 3: Report    │────►│  Work Items       │
│  + PR Comment       │     │  on Team Board    │
└─────────┬───────────┘     └──────────────────┘
          │
          ▼
┌─────────────────────┐
│  Stage 4: Severity  │     Findings exceed threshold?
│  Gate               │─── YES ──► Pipeline blocks merge
└─────────┬───────────┘
          │ YES (findings found)
          ▼
┌─────────────────────┐
│  Stage 5: Agent     │ ◄── Agent writes corrected code
│  Generates Fixes    │
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐
│  Stage 6: Agent     │ ◄── Agent re-scans its own fixes
│  Validates Fixes    │
└─────────┬───────────┘
          │ Validation passes
          ▼
┌─────────────────────┐
│  Stage 7: Fix PR    │ ◄── Automated fix proposal
│  Created            │
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐
│  Stage 8: Human     │ ◄── Person reviews and approves
│  Review & Merge     │
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐
│  Stage 9: Re-scan   │ ◄── Clean scan, gate passes
│  Confirms Clean     │
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐     ┌──────────────────┐
│  Stage 9: Auto-     │────►│  Resolved items   │
│  Resolve Work Items │     │  closed on board  │
└─────────┬───────────┘     └──────────────────┘
          │
          ▼
   Pull Request approved
   Code merged to main ✓
```

---

## Real-World Example

The following is a real run from our test environment, demonstrating the complete lifecycle.

### The Setup

A developer submitted a pull request containing a Python file with intentional security issues — SQL injection vulnerabilities and hardcoded database credentials.

### What Happened

| Step | What the Agent Did | Result |
|---|---|---|
| Scan | Analysed the submitted code | Found **3 High-severity findings** |
| Report | Posted a summary on the pull request | Developer could see all 3 issues immediately |
| Work Items | Created tickets #33, #34, #35 on the team board | Each issue tracked and assignable |
| Severity Gate | Evaluated against the "High" threshold | **Pipeline blocked the merge** |
| Fix Generation | Wrote corrected code for the vulnerable file | Replaced hardcoded secrets with environment variables; parameterised the SQL query |
| Validation | Re-scanned the corrected code | **0 findings** — all 3 resolved, no new issues |
| Fix PR | Created Pull Request #2 with the corrected file | Ready for human review |

### The Outcome

- 3 vulnerabilities found, 3 vulnerabilities fixed, 0 remaining
- All changes presented for human review before any code was merged
- Total elapsed time: approximately 80 seconds from scan start to fix PR creation

---

## Key Principles

### The Agent Suggests, Humans Decide

The AI agent is a powerful assistant, but it is not the decision-maker. Every fix it proposes must be reviewed and approved by a person before it can be merged. This ensures accountability, judgement, and oversight remain with the team.

### Defence in Depth

The lifecycle includes multiple checkpoints:

1. **Initial scan** catches problems early
2. **Severity gate** prevents risky code from progressing
3. **Self-validation** ensures fixes actually work
4. **Human review** adds professional judgement
5. **Re-scan after merge** confirms the final result
6. **Automatic work item resolution** keeps the team board in sync with reality

No single checkpoint is the whole story. Together, they create a layered defence.

### Continuous and Automatic

Once configured, the entire process runs without anyone needing to remember, schedule, or trigger it. Every pull request is scanned. Every scan that finds issues triggers fix generation. Every fix is validated. The team simply reviews and approves.

### Full Traceability

Every action the agent takes is recorded:

- Scan results are saved as pipeline artifacts
- Findings become tracked work items on the team board
- Resolved work items are closed automatically with a comment linking to the verifying scan
- Fix PRs document exactly what was changed and why
- Pipeline logs provide a complete audit trail

---

## Frequently Asked Questions

**Can the agent change code without someone approving it?**
No. The agent creates a separate pull request with its suggested changes. A team member must review and approve it before anything is merged.

**What if the agent's fix is wrong or incomplete?**
The developer can modify the fix, reject it, or write their own solution. The agent's suggestion is a starting point, not a mandate.

**Does this replace manual code review?**
No. It complements it. The agent catches known vulnerability patterns quickly and consistently. Human reviewers bring contextual understanding, business logic awareness, and judgement that AI cannot replicate.

**How long does a scan take?**
Typically under 60 seconds for the scan itself. The full lifecycle — including fix generation and validation — completes in approximately 80 seconds.

**What happens if the scan finds nothing?**
The severity gate passes, a clean summary is posted on the pull request, and the developer can proceed with their merge. No fix PR is created because none is needed.

**Can I control what severity level blocks a merge?**
Yes. The severity gate is configurable. Your team can choose to block only on Critical findings, or on anything High and above, down to blocking on any finding at all.

**What happens to work items when a vulnerability is fixed?**
They are closed automatically. Every time a scan completes, the agent compares the current findings against open work items. If a finding no longer appears, its work item is closed with a comment recording which scan verified the resolution. No manual ticket management is required.
