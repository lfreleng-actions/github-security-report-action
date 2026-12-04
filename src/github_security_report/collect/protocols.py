# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Structural types for the client subset orchestration depends on.

Orchestration accepts any object satisfying these protocols, so both collection
modes are testable without a live network (see ``tests/test_collect.py``).
:class:`ClientProtocol` is the org-mode surface (bulk sweeps plus bounded
per-repo probes); :class:`RepoClientProtocol` is the smaller repo-mode surface
built entirely from per-repository endpoints.
"""

from __future__ import annotations

import datetime as dt
from typing import Protocol

from github_security_report.authors import OrgMembership
from github_security_report.client.analyses import ToolReads
from github_security_report.client.workflow_runs import RunDrillDown, RunListing
from github_security_report.code_quality import CodeQualitySetup
from github_security_report.codeql.facts import CodeQLConfiguration, DefaultSetup
from github_security_report.models import Repo, RepoGraphData
from github_security_report.workflow_runs import WorkflowRunRecord


class ClientProtocol(Protocol):
    """The subset of :class:`client.GitHubClient` that orchestration needs."""

    async def list_org_repos(self, org: str) -> tuple[int, list[Repo]]:
        """List an organisation's repositories with the read status."""
        raise NotImplementedError

    async def org_bulk_alerts(self, org: str, kind: str) -> tuple[int, list[dict]]:
        """Fetch an organisation's alerts of one kind in a single sweep."""
        raise NotImplementedError

    async def org_workflow_rulesets(self, org: str) -> tuple[int, list[dict]]:
        """Fetch the organisation's workflow rulesets."""
        raise NotImplementedError

    async def org_members(self, org: str) -> OrgMembership:
        """Return the organisation's member logins, normalised.

        Members of ``None`` mean membership could not be read in full, which is
        not the same as an organisation with no members: the caller must not
        treat a missing member as evidence that an author is an outsider. The
        result's ``gap`` says why it could not be read.
        """
        raise NotImplementedError

    async def viewer_login(self) -> str:
        """Return the authenticated account's login, lower-cased.

        An empty string means the account could not be read, in which case no
        pull request counts as assigned to the caller.
        """
        raise NotImplementedError

    async def code_scanning_tool_reads(
        self, org: str, repo: str, tools: tuple[str, ...] | None = None
    ) -> ToolReads:
        """Return the code-scanning tools enabled on a repository."""
        raise NotImplementedError

    async def code_scanning_tool_present(self, org: str, repo: str, tool: str) -> bool:
        """Whether ``tool`` has uploaded code-scanning analyses to the repo."""
        raise NotImplementedError

    async def publisher_recent_success(
        self, org: str, repo: str, workflow_file: str, since: dt.datetime
    ) -> bool:
        """Whether an org publisher workflow succeeded on or after ``since``."""
        raise NotImplementedError

    async def secret_scanning_status(self, org: str, repo: str) -> int:
        """Return the secret-scanning read status for a repository."""
        raise NotImplementedError

    async def scorecard_score(self, org: str, repo: str) -> tuple[int, float | None]:
        """Return a repository's OpenSSF Scorecard score and read status."""
        raise NotImplementedError

    async def automated_security_fixes(self, org: str, repo: str) -> bool | None:
        """Whether Dependabot automated security fixes are enabled."""
        raise NotImplementedError

    async def private_vulnerability_reporting(self, org: str, repo: str) -> bool | None:
        """Whether private vulnerability reporting is enabled for a repository."""
        raise NotImplementedError

    async def code_quality_setup(self, org: str, repo: str) -> CodeQualitySetup | None:
        """The repository's Code Quality setup, or None if unreadable."""
        raise NotImplementedError

    async def codeql_configurations(
        self, org: str, repo: str, branch: str
    ) -> tuple[int, tuple[CodeQLConfiguration, ...]]:
        """Every CodeQL configuration on ``branch``, with the read status."""
        raise NotImplementedError

    async def codeql_default_setup(self, org: str, repo: str) -> DefaultSetup | None:
        """The repository's CodeQL default-setup state, or None if unreadable."""
        raise NotImplementedError

    async def workflow_state(self, org: str, repo: str, path: str) -> str | None:
        """The Actions state of the workflow at ``path``, or None if unreadable."""
        raise NotImplementedError

    async def repo_graph_batch(
        self, org: str, names: list[str]
    ) -> dict[str, RepoGraphData]:
        """Fetch batched per-repo GraphQL data keyed by repository name."""
        raise NotImplementedError

    async def workflow_runs(
        self,
        org: str,
        repo: str,
        *,
        default_branch: str,
        params: dict[str, object] | None = None,
        stop_before: dt.datetime | None = None,
        etag: str | None = None,
    ) -> RunListing:
        """Walk a repository's workflow-run listing into parsed records."""
        raise NotImplementedError

    async def workflow_run(
        self, org: str, repo: str, run_id: int, *, default_branch: str
    ) -> WorkflowRunRecord | None:
        """Re-read one workflow run, or None when it could not be read."""
        raise NotImplementedError

    async def workflow_run_jobs(
        self, org: str, node_ids: list[str]
    ) -> dict[str, RunDrillDown]:
        """The failing jobs of many runs in one GraphQL query, by node id."""
        raise NotImplementedError


class RepoClientProtocol(Protocol):
    """Extra per-repo methods needed for repo mode."""

    async def get_repo(self, org: str, repo: str) -> Repo | None:
        """Fetch a single repository, or None when it is absent."""
        raise NotImplementedError

    async def code_scanning_tool_reads(
        self, org: str, repo: str, tools: tuple[str, ...] | None = None
    ) -> ToolReads:
        """Return the code-scanning tools enabled on a repository."""
        raise NotImplementedError

    async def repo_code_scanning_alerts(
        self, org: str, repo: str
    ) -> tuple[int, list[dict]]:
        """Fetch a repository's code-scanning alerts with the read status."""
        raise NotImplementedError

    async def repo_secret_scanning(self, org: str, repo: str) -> tuple[int, int, int]:
        """Return a repo's secret-scanning enablement, read status and count."""
        raise NotImplementedError

    async def dependabot_enabled(self, org: str, repo: str) -> bool | None:
        """Whether Dependabot alerts are enabled for a repository."""
        raise NotImplementedError

    async def repo_dependabot_alerts(
        self, org: str, repo: str
    ) -> tuple[int, list[dict]]:
        """Fetch a repository's Dependabot alerts with the read status."""
        raise NotImplementedError

    async def repo_branch_rules(
        self, org: str, repo: str, branch: str
    ) -> tuple[int, list[dict]]:
        """Fetch the branch-protection rules for a repository branch."""
        raise NotImplementedError

    async def scorecard_score(self, org: str, repo: str) -> tuple[int, float | None]:
        """Return a repository's OpenSSF Scorecard score and read status."""
        raise NotImplementedError
