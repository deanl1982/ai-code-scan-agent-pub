"""
devops_client.py — Azure DevOps REST API client for the AI Code Scan Agent.

Handles all interactions with Azure DevOps, including:
  - Creating fix branches from PR source branches
  - Committing suggested code fixes to the fix branch
  - Creating pull requests for human review
  - Posting scan summaries as PR comments

All operations use the Azure DevOps REST API v7.1 and authenticate
via a Personal Access Token (PAT) or managed identity OAuth token.

Human-in-the-loop: The agent NEVER commits directly to the developer's
branch. It creates a separate fix branch and PR that requires human
review and approval before merge.
"""

from __future__ import annotations

import base64
import json
import logging
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote

import httpx

from .config import AgentConfig
from .models import FindingSummary, FixPRResult, SeverityCounts, ValidationReport

logger = logging.getLogger(__name__)

# Azure DevOps REST API version
API_VERSION = "7.1"

# Map finding severity to ADO work item priority (1 = highest, 4 = lowest)
SEVERITY_TO_PRIORITY = {
    "Critical": 1,
    "High": 2,
    "Medium": 3,
    "Low": 4,
}


class DevOpsClient:
    """
    Client for Azure DevOps REST API operations.

    Creates fix branches, commits code changes, opens PRs, and posts
    comments — all through the Azure DevOps REST API. Designed for
    human-in-the-loop workflows where the agent suggests fixes but
    humans approve and merge them.
    """

    def __init__(self, config: AgentConfig):
        """
        Initialise the DevOps client with agent configuration.

        Args:
            config: Agent configuration containing DevOps org URL and PAT.
        """
        self.config = config
        self.base_url = config.azure_devops_org_url.rstrip("/")

        # Build the auth header from the PAT.
        # Azure DevOps REST API uses Basic auth with an empty username and PAT as password.
        if config.azure_devops_pat:
            token = base64.b64encode(f":{config.azure_devops_pat}".encode()).decode()
            self._auth_header = f"Basic {token}"
        else:
            self._auth_header = ""

    def _headers(self) -> dict[str, str]:
        """Build HTTP headers for Azure DevOps API requests."""
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self._auth_header:
            headers["Authorization"] = self._auth_header
        return headers

    def _api_url(self, project: str, path: str) -> str:
        """
        Build a full Azure DevOps API URL.

        Args:
            project: Azure DevOps project name.
            path: API path (e.g. "/_apis/git/repositories").
        """
        encoded_project = quote(project, safe="")
        return f"{self.base_url}/{encoded_project}{path}?api-version={API_VERSION}"

    async def create_fix_branch_and_pr(
        self,
        project_name: str,
        repository_id: str,
        source_branch: str,
        fixes: list[dict],
        findings: list[FindingSummary],
        severity_counts: SeverityCounts,
        pull_request_id: Optional[int] = None,
    ) -> FixPRResult:
        """
        Create a fix branch with suggested code changes and open a PR.

        This is the main human-in-the-loop entry point. The workflow is:
          1. Get the latest commit on the source branch
          2. Create a fix branch from that commit
          3. Commit all suggested fixes to the fix branch
          4. Create a PR from fix branch → source branch
          5. Add the PR author and configured reviewers

        Args:
            project_name: Azure DevOps project name.
            repository_id: Git repository ID or name.
            source_branch: The PR source branch to base fixes on.
            fixes: List of fix dicts with keys: path, content, description.
            findings: List of findings that the fixes address.
            severity_counts: Severity counts for the PR description.
            pull_request_id: Original PR ID (for cross-referencing).

        Returns:
            FixPRResult with the created PR details.
        """
        if not fixes:
            return FixPRResult(
                created=False,
                message="No fixable vulnerabilities detected — no fix PR created.",
            )

        if not self._auth_header:
            return FixPRResult(
                created=False,
                message="Azure DevOps PAT not configured — cannot create fix PR. "
                        "Set AZURE_DEVOPS_PAT to enable automated fix PRs.",
            )

        try:
            # Step 1: Resolve the source branch ref and its latest commit
            source_ref = self._normalize_branch_ref(source_branch)
            latest_commit = await self._get_branch_head(project_name, repository_id, source_ref)

            # Step 2: Create the fix branch
            timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
            fix_branch_name = f"fix/security-scan-{timestamp}"
            fix_ref = f"refs/heads/{fix_branch_name}"

            await self._create_branch(
                project_name, repository_id, fix_ref, latest_commit
            )
            logger.info("Created fix branch: %s", fix_branch_name)

            # Step 3: Commit fixes to the fix branch
            await self._push_changes(
                project_name,
                repository_id,
                fix_ref,
                latest_commit,
                fixes,
            )
            logger.info("Committed %d fix(es) to %s", len(fixes), fix_branch_name)

            # Step 4: Create the pull request
            pr_title = (
                f"Security fixes: {severity_counts.total} "
                f"vulnerabilities addressed"
            )
            pr_description = self._build_pr_description(
                findings, severity_counts, pull_request_id
            )

            pr_url = await self._create_pull_request(
                project_name,
                repository_id,
                source_ref=fix_ref,
                target_ref=source_ref,
                title=pr_title,
                description=pr_description,
            )
            logger.info("Created fix PR: %s", pr_url)

            return FixPRResult(
                created=True,
                pr_url=pr_url,
                branch_name=fix_branch_name,
                files_modified=len(fixes),
                message=f"Fix PR created with {len(fixes)} file changes for review.",
            )

        except Exception as e:
            logger.error("Failed to create fix PR: %s", str(e))
            return FixPRResult(
                created=False,
                message=f"Failed to create fix PR: {str(e)}",
            )

    async def post_pr_comment(
        self,
        project_name: str,
        repository_id: str,
        pull_request_id: int,
        executive_summary: str,
        severity_counts: SeverityCounts,
        findings: list[FindingSummary],
        gate_passed: bool,
    ) -> bool:
        """
        Post the scan summary as a comment on the original pull request.

        Formats the executive summary, severity table, and gate result
        into a readable markdown comment on the PR.

        Args:
            project_name: Azure DevOps project name.
            repository_id: Git repository ID or name.
            pull_request_id: The PR to comment on.
            executive_summary: Plain-text executive summary.
            severity_counts: Finding counts by severity.
            findings: Individual finding summaries.
            gate_passed: Whether the severity gate passed.

        Returns:
            True if the comment was posted successfully.
        """
        if not self._auth_header:
            logger.warning("Azure DevOps PAT not configured — cannot post PR comment.")
            return False

        # Build the comment markdown
        gate_icon = "✅" if gate_passed else "❌"
        gate_text = "PASSED" if gate_passed else "FAILED"

        comment_lines = [
            "## 🔒 Security Scan Results",
            "",
            f"**Gate Status**: {gate_icon} {gate_text}",
            "",
            "### Vulnerability Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
            f"| Critical | {severity_counts.critical} |",
            f"| High | {severity_counts.high} |",
            f"| Medium | {severity_counts.medium} |",
            f"| Low | {severity_counts.low} |",
            f"| **Total** | **{severity_counts.total}** |",
            "",
            "### Executive Summary",
            "",
            executive_summary,
            "",
            "---",
            "*This comment was generated automatically by the AI Code Scan Agent. "
            "See the pipeline artifacts for the full SECURITY_AUDIT.md report.*",
        ]

        comment_body = "\n".join(comment_lines)

        try:
            url = self._api_url(
                project_name,
                f"/_apis/git/repositories/{quote(repository_id, safe='')}"
                f"/pullRequests/{pull_request_id}/threads",
            )

            payload = {
                "comments": [
                    {
                        "parentCommentId": 0,
                        "content": comment_body,
                        "commentType": 1,  # Text comment
                    }
                ],
                "status": 1,  # Active thread
            }

            async with httpx.AsyncClient(timeout=30) as client:
                response = await client.post(url, headers=self._headers(), json=payload)
                response.raise_for_status()

            logger.info("Posted scan summary to PR #%d", pull_request_id)
            return True

        except Exception as e:
            logger.error("Failed to post PR comment: %s", str(e))
            return False

    async def create_work_items(
        self,
        project_name: str,
        repository_name: str,
        area_path: str,
        findings: list[FindingSummary],
        scan_id: str,
        pull_request_id: int | None = None,
        build_id: str | None = None,
    ) -> list[dict]:
        """
        Create an Azure DevOps Issue work item for each security finding.

        Each work item includes:
          - Title with finding ID and severity
          - Comprehensive description with all audit details
          - Proposed code fix
          - Priority mapped from severity (1=Critical, 2=High, 3=Medium, 4=Low)
          - Area path set to the specified team board
          - Build artifact link for pipeline run traceability

        Args:
            project_name: Azure DevOps project name.
            repository_name: Name of the scanned repository.
            area_path: Area path for the work items (e.g. "MyProject\\MyTeam").
            findings: List of finding summaries to create work items for.
            scan_id: Scan identifier for traceability.
            pull_request_id: Optional PR ID for cross-referencing.
            build_id: Pipeline build ID for linking work items to the run.

        Returns:
            List of dicts with keys: finding_id, work_item_id, url.
        """
        if not self._auth_header:
            logger.warning("Azure DevOps PAT not configured — cannot create work items.")
            return []

        if not findings:
            logger.info("No findings — no work items to create.")
            return []

        created = []
        for finding in findings:
            try:
                work_item = await self._create_issue(
                    project_name=project_name,
                    area_path=area_path,
                    finding=finding,
                    repository_name=repository_name,
                    scan_id=scan_id,
                    pull_request_id=pull_request_id,
                    build_id=build_id,
                )
                created.append(work_item)
                logger.info(
                    "Created work item #%s for %s (%s)",
                    work_item["work_item_id"],
                    finding.finding_id,
                    finding.severity.value,
                )
            except httpx.HTTPStatusError as e:
                logger.error(
                    "Failed to create work item for %s: %s — %s",
                    finding.finding_id,
                    str(e),
                    e.response.text[:500],
                )
            except Exception as e:
                logger.error(
                    "Failed to create work item for %s: %s",
                    finding.finding_id,
                    str(e),
                )

        logger.info(
            "Created %d/%d work items for scan %s",
            len(created), len(findings), scan_id,
        )
        return created

    async def _create_issue(
        self,
        project_name: str,
        area_path: str,
        finding: FindingSummary,
        repository_name: str,
        scan_id: str,
        pull_request_id: int | None = None,
        build_id: str | None = None,
    ) -> dict:
        """Create a single Issue work item for a finding."""
        priority = SEVERITY_TO_PRIORITY.get(finding.severity.value, 3)

        title = (
            f"[{finding.severity.value}] {finding.finding_id}: "
            f"{finding.title}"
        )

        description = self._build_work_item_description(
            finding=finding,
            repository_name=repository_name,
            scan_id=scan_id,
            pull_request_id=pull_request_id,
        )

        # Azure DevOps PATCH document for work item creation
        patch_document = [
            {"op": "add", "path": "/fields/System.Title", "value": title},
            {"op": "add", "path": "/fields/System.Description", "value": description},
            {"op": "add", "path": "/fields/System.AreaPath", "value": area_path},
            {"op": "add", "path": "/fields/Microsoft.VSTS.Common.Priority", "value": priority},
            {"op": "add", "path": "/fields/System.Tags", "value": f"security; {finding.severity.value}; {finding.cwe_id}; automated"},
        ]

        # Link the work item to the pipeline run for traceability
        if build_id:
            patch_document.append({
                "op": "add",
                "path": "/relations/-",
                "value": {
                    "rel": "ArtifactLink",
                    "url": f"vstfs:///Build/Build/{build_id}",
                    "attributes": {"name": "Build"},
                },
            })

        encoded_project = quote(project_name, safe="")
        url = (
            f"{self.base_url}/{encoded_project}/_apis/wit/workitems/$Issue"
            f"?api-version={API_VERSION}"
        )

        headers = self._headers()
        headers["Content-Type"] = "application/json-patch+json"

        async with httpx.AsyncClient(timeout=30) as client:
            # Use content= instead of json= to prevent httpx from
            # overriding Content-Type back to application/json.
            response = await client.post(
                url,
                headers=headers,
                content=json.dumps(patch_document),
            )
            response.raise_for_status()

        data = response.json()
        work_item_id = data["id"]
        work_item_url = data.get("_links", {}).get("html", {}).get("href", "")

        return {
            "finding_id": finding.finding_id,
            "work_item_id": work_item_id,
            "url": work_item_url,
        }

    def _build_work_item_description(
        self,
        finding: FindingSummary,
        repository_name: str,
        scan_id: str,
        pull_request_id: int | None = None,
    ) -> str:
        """Build a comprehensive HTML description for the work item."""
        lines = [
            f"<h2>{finding.finding_id}: {finding.title}</h2>",
            "",
            "<table>",
            f"<tr><td><b>Severity</b></td><td>{finding.severity.value}</td></tr>",
            f"<tr><td><b>CVSS Score</b></td><td>{finding.cvss_score}</td></tr>",
            f"<tr><td><b>CWE</b></td><td>{finding.cwe_id}</td></tr>",
            f"<tr><td><b>OWASP Category</b></td><td>{finding.owasp_category}</td></tr>",
            f"<tr><td><b>File</b></td><td><code>{finding.file_path}</code></td></tr>",
        ]
        if finding.line_number:
            lines.append(f"<tr><td><b>Line</b></td><td>{finding.line_number}</td></tr>")
        lines.extend([
            f"<tr><td><b>Effort</b></td><td>{finding.effort}</td></tr>",
            f"<tr><td><b>Repository</b></td><td>{repository_name}</td></tr>",
            f"<tr><td><b>Scan ID</b></td><td>{scan_id}</td></tr>",
        ])
        if pull_request_id:
            lines.append(f"<tr><td><b>PR</b></td><td>#{pull_request_id}</td></tr>")
        lines.append("</table>")
        lines.append("")

        # What's wrong
        if finding.description:
            lines.extend([
                "<h3>What's Wrong</h3>",
                f"<p>{finding.description}</p>",
                "",
            ])

        # Attacker scenario
        if finding.attacker_scenario:
            lines.extend([
                "<h3>What an Attacker Could Do</h3>",
                f"<p>{finding.attacker_scenario}</p>",
                "",
            ])

        # Proposed fix
        if finding.fix:
            fix_html = finding.fix.replace("\n", "<br/>")
            lines.extend([
                "<h3>Proposed Code Fix</h3>",
                f"<pre><code>{fix_html}</code></pre>",
                "",
            ])

        lines.extend([
            "<hr/>",
            "<p><i>This work item was created automatically by the AI Code Scan Agent. "
            "Review the proposed fix and verify it does not introduce regressions.</i></p>",
        ])

        return "\n".join(lines)

    async def find_existing_fix_pr(
        self,
        project_name: str,
        repository_id: str,
        target_branch: str,
    ) -> Optional[dict]:
        """
        Find an existing active fix PR targeting the given branch.

        Searches for PRs with the 'security' and 'automated' labels
        that target the given branch and have an active status.

        Args:
            project_name: Azure DevOps project name.
            repository_id: Git repository ID or name.
            target_branch: The branch that the fix PR should target.

        Returns:
            Dict with keys: pr_id, branch_name, url — or None if not found.
        """
        if not self._auth_header:
            return None

        target_ref = self._normalize_branch_ref(target_branch)

        try:
            url = self._api_url(
                project_name,
                f"/_apis/git/repositories/{quote(repository_id, safe='')}/pullrequests",
            )
            # Filter to active PRs targeting the source branch
            url += f"&searchCriteria.status=active&searchCriteria.targetRefName={quote(target_ref, safe='')}"

            async with httpx.AsyncClient(timeout=30) as client:
                response = await client.get(url, headers=self._headers())
                response.raise_for_status()

            prs = response.json().get("value", [])

            # Find a PR with both security and automated labels
            for pr in prs:
                labels = {lbl.get("name", "") for lbl in pr.get("labels", [])}
                if "security" in labels and "automated" in labels:
                    source_ref = pr.get("sourceRefName", "")
                    branch_name = source_ref.replace("refs/heads/", "")
                    pr_url = pr.get("url", "")
                    logger.info(
                        "Found existing fix PR #%d on branch %s",
                        pr["pullRequestId"],
                        branch_name,
                    )
                    return {
                        "pr_id": pr["pullRequestId"],
                        "branch_name": branch_name,
                        "url": pr_url,
                    }

            return None

        except Exception as e:
            logger.error("Failed to search for existing fix PRs: %s", str(e))
            return None

    async def update_fix_pr(
        self,
        project_name: str,
        repository_id: str,
        existing_pr: dict,
        fixes: list[dict],
        findings: list[FindingSummary],
        severity_counts: SeverityCounts,
        validation: Optional[ValidationReport] = None,
        pull_request_id: Optional[int] = None,
    ) -> FixPRResult:
        """
        Update an existing fix PR with new fixes.

        Pushes new commits to the existing fix branch and updates
        the PR description.

        Args:
            project_name: Azure DevOps project name.
            repository_id: Git repository ID or name.
            existing_pr: Dict from find_existing_fix_pr() with pr_id, branch_name, url.
            fixes: List of fix dicts with keys: path, content, description.
            findings: List of findings that the fixes address.
            severity_counts: Severity counts for the PR description.
            validation: Optional validation report.
            pull_request_id: Original PR ID (for cross-referencing).

        Returns:
            FixPRResult with the updated PR details.
        """
        if not fixes:
            return FixPRResult(
                created=False,
                message="No fixes to push — existing fix PR unchanged.",
            )

        try:
            fix_ref = f"refs/heads/{existing_pr['branch_name']}"
            latest_commit = await self._get_branch_head(
                project_name, repository_id, fix_ref
            )

            # Push new fixes to the existing branch
            await self._push_changes(
                project_name,
                repository_id,
                fix_ref,
                latest_commit,
                fixes,
            )
            logger.info(
                "Pushed %d fix(es) to existing branch %s",
                len(fixes),
                existing_pr["branch_name"],
            )

            # Update the PR description
            pr_description = self._build_pr_description(
                findings, severity_counts, pull_request_id, validation
            )
            await self._update_pull_request_description(
                project_name,
                repository_id,
                existing_pr["pr_id"],
                pr_description,
            )

            # Post a comment noting the update
            comment = (
                f"🔄 **Fix PR Updated** — pushed {len(fixes)} file change(s) "
                f"from latest security scan."
            )
            if validation:
                comment += (
                    f"\n\n**Validation**: {len(validation.resolved_findings)} resolved, "
                    f"{len(validation.persisting_findings)} persisting, "
                    f"{len(validation.new_findings)} new"
                )
            await self._post_pr_thread_comment(
                project_name, repository_id, existing_pr["pr_id"], comment
            )

            return FixPRResult(
                created=True,
                pr_url=existing_pr["url"],
                branch_name=existing_pr["branch_name"],
                files_modified=len(fixes),
                message=f"Updated existing fix PR with {len(fixes)} file changes.",
                validation=validation,
            )

        except Exception as e:
            logger.error("Failed to update fix PR: %s", str(e))
            return FixPRResult(
                created=False,
                message=f"Failed to update fix PR: {str(e)}",
            )

    # -----------------------------------------------------------------------
    # Private helper methods
    # -----------------------------------------------------------------------

    def _normalize_branch_ref(self, branch: str) -> str:
        """Ensure a branch name has the refs/heads/ prefix."""
        if branch.startswith("refs/"):
            return branch
        return f"refs/heads/{branch}"

    async def _get_branch_head(
        self, project: str, repo_id: str, ref: str
    ) -> str:
        """Get the latest commit SHA for a branch reference."""
        url = self._api_url(
            project,
            f"/_apis/git/repositories/{quote(repo_id, safe='')}/refs",
        )
        # Add filter query parameter
        url += f"&filter={quote(ref.replace('refs/', ''), safe='')}"

        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(url, headers=self._headers())
            response.raise_for_status()

        data = response.json()
        refs = data.get("value", [])
        if not refs:
            raise ValueError(f"Branch not found: {ref}")

        return refs[0]["objectId"]

    async def _create_branch(
        self, project: str, repo_id: str, ref: str, from_commit: str
    ) -> None:
        """Create a new branch from a specific commit."""
        url = self._api_url(
            project,
            f"/_apis/git/repositories/{quote(repo_id, safe='')}/refs",
        )

        payload = [
            {
                "name": ref,
                "oldObjectId": "0000000000000000000000000000000000000000",
                "newObjectId": from_commit,
            }
        ]

        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(url, headers=self._headers(), json=payload)
            response.raise_for_status()

    async def _push_changes(
        self,
        project: str,
        repo_id: str,
        ref: str,
        base_commit: str,
        fixes: list[dict],
    ) -> None:
        """
        Push file changes to a branch.

        Creates a new commit on the specified branch with the provided
        file changes.

        Args:
            fixes: List of dicts with keys:
                   - path: file path in the repo
                   - content: new file content
                   - description: change description for the commit message
        """
        url = self._api_url(
            project,
            f"/_apis/git/repositories/{quote(repo_id, safe='')}/pushes",
        )

        # Build the list of file changes
        changes = []
        for fix in fixes:
            changes.append({
                "changeType": "edit",
                "item": {"path": fix["path"]},
                "newContent": {
                    "content": fix["content"],
                    "contentType": "rawtext",
                },
            })

        # Build commit message from fix descriptions
        descriptions = [f"- {fix.get('description', 'Security fix')}" for fix in fixes]
        commit_message = (
            "fix(security): automated security fixes\n\n"
            "Changes applied by AI Code Scan Agent:\n"
            + "\n".join(descriptions)
        )

        payload = {
            "refUpdates": [{"name": ref, "oldObjectId": base_commit}],
            "commits": [
                {
                    "comment": commit_message,
                    "changes": changes,
                }
            ],
        }

        async with httpx.AsyncClient(timeout=60) as client:
            response = await client.post(url, headers=self._headers(), json=payload)
            response.raise_for_status()

    async def _create_pull_request(
        self,
        project: str,
        repo_id: str,
        source_ref: str,
        target_ref: str,
        title: str,
        description: str,
    ) -> str:
        """
        Create a pull request and return its web URL.

        The PR is created with 'security' and 'automated' labels and
        is set to auto-complete disabled (requires human approval).
        """
        url = self._api_url(
            project,
            f"/_apis/git/repositories/{quote(repo_id, safe='')}/pullrequests",
        )

        payload = {
            "sourceRefName": source_ref,
            "targetRefName": target_ref,
            "title": title,
            "description": description,
            "labels": [
                {"name": "security"},
                {"name": "automated"},
            ],
            # Do NOT set autoCompleteSetBy — require human review
        }

        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(url, headers=self._headers(), json=payload)
            response.raise_for_status()

        pr_data = response.json()
        # Return the web URL for the PR, falling back to the API URL
        return pr_data.get("url", pr_data.get("_links", {}).get("web", {}).get("href", ""))

    def _build_pr_description(
        self,
        findings: list[FindingSummary],
        severity_counts: SeverityCounts,
        original_pr_id: Optional[int] = None,
        validation: Optional[ValidationReport] = None,
    ) -> str:
        """
        Build a markdown description for the fix pull request.

        Includes a summary of addressed findings, severity counts,
        and a link back to the original PR.
        """
        lines = [
            "## Automated Security Fixes",
            "",
            "This PR was created automatically by the **AI Code Scan Agent** "
            "to address security vulnerabilities detected during code scanning.",
            "",
            "### ⚠️ Human Review Required",
            "",
            "**Please review all changes carefully before merging.** These fixes "
            "were generated by an AI model and may need adjustment for your "
            "specific context. The agent cannot guarantee that fixes do not "
            "introduce regressions.",
            "",
            "### Vulnerabilities Addressed",
            "",
            f"| Severity | Count |",
            f"|----------|-------|",
            f"| Critical | {severity_counts.critical} |",
            f"| High | {severity_counts.high} |",
            f"| Medium | {severity_counts.medium} |",
            f"| Low | {severity_counts.low} |",
            f"| **Total** | **{severity_counts.total}** |",
            "",
        ]

        if findings:
            lines.append("### Findings Addressed")
            lines.append("")
            for f in findings[:20]:  # Limit to first 20 to avoid overly long descriptions
                lines.append(f"- **{f.finding_id}** ({f.severity.value}): {f.title}")
            if len(findings) > 20:
                lines.append(f"- ... and {len(findings) - 20} more (see full report)")
            lines.append("")

        if original_pr_id:
            lines.append(f"**Original PR**: #{original_pr_id}")
            lines.append("")

        if validation:
            lines.append("### Validation Results")
            lines.append("")
            lines.append(
                f"- **Resolved**: {len(validation.resolved_findings)} finding(s)"
            )
            lines.append(
                f"- **Persisting**: {len(validation.persisting_findings)} finding(s)"
            )
            if validation.new_findings:
                lines.append(
                    f"- **⚠️ New findings introduced**: {len(validation.new_findings)}"
                )
            lines.append(
                f"- **Files validated**: {validation.files_passed}/{validation.files_validated} passed"
            )
            lines.append("")

        lines.extend([
            "---",
            "*Generated by [AI Code Scan Agent]"
            "(https://github.com/your-org/ai-code-scan-agent) — "
            "review and approve before merging.*",
        ])

        return "\n".join(lines)

    async def _update_pull_request_description(
        self,
        project: str,
        repo_id: str,
        pr_id: int,
        description: str,
    ) -> None:
        """Update the description of an existing pull request."""
        url = self._api_url(
            project,
            f"/_apis/git/repositories/{quote(repo_id, safe='')}"
            f"/pullrequests/{pr_id}",
        )

        payload = {"description": description}

        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.patch(url, headers=self._headers(), json=payload)
            response.raise_for_status()

    async def _post_pr_thread_comment(
        self,
        project: str,
        repo_id: str,
        pr_id: int,
        content: str,
    ) -> None:
        """Post a comment thread on a pull request."""
        url = self._api_url(
            project,
            f"/_apis/git/repositories/{quote(repo_id, safe='')}"
            f"/pullRequests/{pr_id}/threads",
        )

        payload = {
            "comments": [
                {
                    "parentCommentId": 0,
                    "content": content,
                    "commentType": 1,
                }
            ],
            "status": 1,
        }

        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(url, headers=self._headers(), json=payload)
            response.raise_for_status()

    async def resolve_work_items(
        self,
        project_name: str,
        area_path: str,
        current_findings: list[FindingSummary],
        scan_id: str,
        build_id: str | None = None,
    ) -> list[dict]:
        """
        Resolve work items for findings that no longer appear in the scan.

        Queries open Issue work items tagged 'security' and 'automated' in the
        configured area path, then transitions any whose title matches a
        finding that is absent from the current scan results to the 'Done'
        state with an explanatory comment.

        Only runs when the scan is clean (zero findings) or when specific
        previously-raised findings have been resolved.

        Args:
            project_name: Azure DevOps project name.
            area_path: Area path to search (e.g. "MyProject\\MyTeam").
            current_findings: Findings from the current scan (may be empty).
            scan_id: Scan identifier for the resolution comment.
            build_id: Optional build ID for traceability.

        Returns:
            List of dicts with keys: work_item_id, title, state.
        """
        if not self._auth_header:
            logger.warning("Azure DevOps PAT not configured — cannot resolve work items.")
            return []

        try:
            # Step 1: Query open work items tagged security + automated
            open_items = await self._query_open_security_items(project_name, area_path)
            if not open_items:
                logger.info("No open security work items found to resolve.")
                return []

            # Step 2: Build a set of active finding signatures from the current scan
            active_signatures = set()
            for f in current_findings:
                active_signatures.add(self._finding_signature(f.title))

            # Step 3: Identify items to close — those whose finding is no longer present
            items_to_close = []
            for item in open_items:
                title = item.get("title", "")
                # Extract the finding title from the work item title pattern:
                # "[Severity] F-N: Finding title"
                finding_title = self._extract_finding_title(title)
                if finding_title and self._finding_signature(finding_title) not in active_signatures:
                    items_to_close.append(item)

            if not items_to_close:
                logger.info(
                    "All %d open security work items still have active findings — nothing to resolve.",
                    len(open_items),
                )
                return []

            # Step 4: Close each resolved item
            resolved = []
            comment = self._build_resolution_comment(scan_id, build_id)
            for item in items_to_close:
                try:
                    await self._close_work_item(
                        project_name, item["id"], comment
                    )
                    resolved.append({
                        "work_item_id": item["id"],
                        "title": item["title"],
                        "state": "Done",
                    })
                    logger.info(
                        "Resolved work item #%d: %s", item["id"], item["title"]
                    )
                except Exception as e:
                    logger.error(
                        "Failed to close work item #%d: %s", item["id"], str(e)
                    )

            logger.info(
                "Resolved %d/%d open security work items (scan %s)",
                len(resolved), len(items_to_close), scan_id,
            )
            return resolved

        except Exception as e:
            logger.error("Failed to resolve work items: %s", str(e))
            return []

    async def _query_open_security_items(
        self, project_name: str, area_path: str
    ) -> list[dict]:
        """
        Query open Issue work items tagged 'security' and 'automated'.

        Uses WIQL (Work Item Query Language) to find items in the given
        area path that are not yet closed.
        """
        encoded_project = quote(project_name, safe="")
        url = (
            f"{self.base_url}/{encoded_project}/_apis/wit/wiql"
            f"?api-version={API_VERSION}"
        )

        # WIQL query: open issues tagged security + automated in the area path
        wiql = (
            "SELECT [System.Id], [System.Title], [System.State] "
            "FROM WorkItems "
            "WHERE [System.WorkItemType] = 'Issue' "
            "AND [System.State] <> 'Done' "
            f"AND [System.AreaPath] = '{area_path}' "
            "AND [System.Tags] CONTAINS 'security' "
            "AND [System.Tags] CONTAINS 'automated' "
            "ORDER BY [System.CreatedDate] DESC"
        )

        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                url,
                headers=self._headers(),
                json={"query": wiql},
            )
            response.raise_for_status()

        work_item_refs = response.json().get("workItems", [])
        if not work_item_refs:
            return []

        # Fetch the actual work item details (title, state) in batches
        ids = [ref["id"] for ref in work_item_refs[:200]]  # cap at 200
        return await self._get_work_item_details(project_name, ids)

    async def _get_work_item_details(
        self, project_name: str, ids: list[int]
    ) -> list[dict]:
        """Fetch work item details (id, title, state) by IDs."""
        encoded_project = quote(project_name, safe="")
        url = (
            f"{self.base_url}/{encoded_project}/_apis/wit/workitems"
            f"?ids={','.join(str(i) for i in ids)}"
            f"&fields=System.Id,System.Title,System.State"
            f"&api-version={API_VERSION}"
        )

        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(url, headers=self._headers())
            response.raise_for_status()

        items = response.json().get("value", [])
        return [
            {
                "id": item["id"],
                "title": item["fields"].get("System.Title", ""),
                "state": item["fields"].get("System.State", ""),
            }
            for item in items
        ]

    async def _close_work_item(
        self, project_name: str, work_item_id: int, comment: str
    ) -> None:
        """Transition a work item to Done state with a resolution comment."""
        encoded_project = quote(project_name, safe="")
        url = (
            f"{self.base_url}/{encoded_project}/_apis/wit/workitems/{work_item_id}"
            f"?api-version={API_VERSION}"
        )

        patch_document = [
            {
                "op": "add",
                "path": "/fields/System.State",
                "value": "Done",
            },
            {
                "op": "add",
                "path": "/fields/System.History",
                "value": comment,
            },
        ]

        headers = self._headers()
        headers["Content-Type"] = "application/json-patch+json"

        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.patch(
                url,
                headers=headers,
                content=json.dumps(patch_document),
            )
            response.raise_for_status()

    @staticmethod
    def _finding_signature(title: str) -> str:
        """Normalise a finding title for matching across scans."""
        return title.strip().lower()

    @staticmethod
    def _extract_finding_title(work_item_title: str) -> str:
        """
        Extract the finding title from a work item title.

        Work item titles follow the pattern: "[Severity] F-N: Finding title"
        Returns the "Finding title" portion, or empty string if unparseable.
        """
        # Look for the pattern after "F-N: " or similar finding ID prefix
        parts = work_item_title.split(": ", 1)
        if len(parts) == 2:
            return parts[1].strip()
        return ""

    @staticmethod
    def _build_resolution_comment(scan_id: str, build_id: str | None) -> str:
        """Build the HTML comment posted when closing a resolved work item."""
        lines = [
            "<p><b>✅ Resolved</b> — this vulnerability was not detected in the latest security scan.</p>",
            f"<p>Verified by scan <b>{scan_id}</b>",
        ]
        if build_id:
            lines[-1] += f" (build #{build_id})"
        lines[-1] += ".</p>"
        lines.append(
            "<p><i>Closed automatically by the AI Code Scan Agent.</i></p>"
        )
        return "\n".join(lines)
