# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Tests for org-mode orchestration, using a fake (in-memory) client."""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import re

import pytest

from github_security_report import collect, layout, pulls, scope
from github_security_report.authors import MembershipGap, OrgMembership
from github_security_report.categories import CategoryKey
from github_security_report.client import GraphBatchError
from github_security_report.client.analyses import ToolReads
from github_security_report.client.workflow_runs import RunDrillDown, RunListing
from github_security_report.code_quality import CodeQualitySetup
from github_security_report.codeql import CodeQLConfiguration, DefaultSetup
from github_security_report.collect.graph import (
    GRAPH_PREFETCH_IN_FLIGHT,
    collect_graph,
)
from github_security_report.config import CategoryToggle, OrgConfig, ReportConfig
from github_security_report.models import Repo, RepoGraphData, RepoState, SignalType
from github_security_report.report import OrgReport, SignalSection
from github_security_report.workflow_runs import WorkflowRunRecord

WHEN = dt.datetime(2026, 6, 16, 9, 0, tzinfo=dt.UTC)


def _repo(name: str, **flags: bool) -> Repo:
    return Repo(
        name,
        f"o/{name}",
        f"https://github.com/o/{name}",
        archived=flags.get("archived", False),
        fork=flags.get("fork", False),
    )


def _cs_alert(repo: str, tool: str, sev: str) -> dict:
    return {
        "repository": {"name": repo},
        "tool": {"name": tool},
        "rule": {"security_severity_level": sev},
    }


class FakeClient:
    """In-memory stand-in satisfying ClientProtocol."""

    def __init__(self) -> None:
        self.repos = [
            _repo("dependamerge"),
            _repo("a-fork", fork=True),
            _repo("git-configure-action"),
        ]
        self.bulk = {
            "code-scanning": [
                _cs_alert("dependamerge", "Scorecard", "high"),
                _cs_alert("dependamerge", "CodeQL", "critical"),
            ],
            "dependabot": [],
            "secret-scanning": [],
        }
        self.tools = {
            "dependamerge": {"CodeQL", "Scorecard"},
            "git-configure-action": {"CodeQL"},
        }
        # Tools whose filtered analyses probe failed, per repository.
        self.unread_tools: dict[str, frozenset[str]] = {}
        self.scores = {"dependamerge": 8.2}
        self.members: set[str] = {"insider"}
        # Why membership is unreadable; None reads ``members`` in full.
        self.membership_gap: MembershipGap | None = None
        # Every identity read, by method name, in call order.
        self.identity_reads: list[str] = []
        self.viewer: str = "insider"
        # "Allow auto-merge" per repository; absent names default to enabled.
        # Unlike the other posture flags this one rides the GraphQL prefetch,
        # so it is set here rather than behind a per-repo helper method.
        self.auto_merge: dict[str, bool] = {}
        # CodeQL scan health: per-repo configurations, default-setup state and
        # the Actions state of each workflow path. Every repository defaults to
        # no CodeQL configurations, so the scan-health tables stay empty unless
        # a test opts in. ``workflow_reads`` records each workflow lookup.
        self.codeql: dict[str, tuple[CodeQLConfiguration, ...]] = {}
        self.default_setup: dict[str, DefaultSetup] = {}
        self.workflows: dict[tuple[str, str], str] = {}
        self.workflow_reads: list[tuple[str, str]] = []
        self.head: dict[str, dt.datetime] = {}
        # Linguist languages per repository (absent: unreadable), and the Code
        # Quality setup each read returns (absent: not configured).
        # ``code_quality_reads`` records every setup read.
        self.languages: dict[str, tuple[str, ...]] = {}
        self.code_quality: dict[str, CodeQualitySetup | None] = {}
        self.code_quality_reads: list[str] = []

    async def list_org_repos(self, org: str) -> tuple[int, list[Repo]]:
        return 200, self.repos

    async def org_members(self, org: str) -> OrgMembership:
        self.identity_reads.append("org_members")
        if self.membership_gap is not None:
            return OrgMembership(members=None, gap=self.membership_gap)
        return OrgMembership(members=frozenset(self.members))

    async def viewer_login(self) -> str:
        self.identity_reads.append("viewer_login")
        return self.viewer

    async def org_bulk_alerts(self, org: str, kind: str) -> tuple[int, list[dict]]:
        return 200, self.bulk[kind]

    async def org_workflow_rulesets(self, org: str) -> tuple[int, list[dict]]:
        # A zizmor ruleset enforcing the central workflow on every repo.
        return 200, [
            {
                "name": "Zizmor scans",
                "enforcement": "active",
                "target": "branch",
                "conditions": {"repository_name": {"include": ["*"], "exclude": []}},
                "rules": [
                    {
                        "type": "workflows",
                        "parameters": {
                            "workflows": [
                                {
                                    "path": ".github/workflows/zizmor.yaml",
                                    "ref": "refs/heads/main",
                                }
                            ]
                        },
                    }
                ],
            }
        ]

    async def code_scanning_tool_reads(
        self, org: str, repo: str, tools: tuple[str, ...] | None = None
    ) -> ToolReads:
        found = self.tools.get(repo, set())
        unread = self.unread_tools.get(repo, frozenset())
        if tools is not None:
            found = found & set(tools)
            unread = unread & frozenset(tools)
        return ToolReads(200, found, unread)

    async def code_scanning_tool_present(self, org: str, repo: str, tool: str) -> bool:
        return tool in self.tools.get(repo, set())

    async def publisher_recent_success(
        self, org: str, repo: str, workflow_file: str, since: dt.datetime
    ) -> bool:
        return False

    async def secret_scanning_status(self, org: str, repo: str) -> int:
        return 200

    async def dependabot_enabled(self, org: str, repo: str) -> bool | None:
        return True

    async def scorecard_score(self, org: str, repo: str) -> tuple[int, float | None]:
        if repo in self.scores:
            return 200, self.scores[repo]
        return 404, None

    async def automated_security_fixes(self, org: str, repo: str) -> bool | None:
        return True

    async def private_vulnerability_reporting(self, org: str, repo: str) -> bool | None:
        return True

    async def code_quality_setup(self, org: str, repo: str) -> CodeQualitySetup | None:
        self.code_quality_reads.append(repo)
        return self.code_quality.get(repo, CodeQualitySetup(configured=False))

    async def codeql_configurations(
        self, org: str, repo: str, branch: str
    ) -> tuple[int, tuple[CodeQLConfiguration, ...]]:
        return 200, self.codeql.get(repo, ())

    async def codeql_default_setup(self, org: str, repo: str) -> DefaultSetup | None:
        return self.default_setup.get(repo, DefaultSetup(configured=False))

    async def workflow_state(self, org: str, repo: str, path: str) -> str | None:
        self.workflow_reads.append((repo, path))
        return self.workflows.get((repo, path))

    async def dependabot_config(self, org: str, repo: str) -> tuple[int, str]:
        return 404, ""  # no Dependabot configuration by default

    async def latest_release_at(self, org: str, repo: str) -> dt.datetime | None:
        return None

    async def latest_tag_at(self, org: str, repo: str) -> dt.datetime | None:
        return None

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
        # No runs anywhere: the Workflow Failures tables are exercised by
        # their own tests with a scripted listing.
        return RunListing(status=200)

    async def workflow_run(
        self, org: str, repo: str, run_id: int, *, default_branch: str
    ) -> WorkflowRunRecord | None:
        return None

    async def workflow_run_jobs(
        self, org: str, node_ids: list[str]
    ) -> dict[str, RunDrillDown]:
        return {}

    async def repo_graph_batch(
        self, org: str, names: list[str]
    ) -> dict[str, RepoGraphData]:
        # Assemble the batched prefetch result from the per-repo helper methods
        # above, so subclasses overriding those helpers flow through unchanged.
        out: dict[str, RepoGraphData] = {}
        for name in names:
            cfg_status, cfg_text = await self.dependabot_config(org, name)
            out[name] = RepoGraphData(
                dependabot_alerts_enabled=await self.dependabot_enabled(org, name),
                auto_merge_allowed=self.auto_merge.get(name, True),
                languages=self.languages.get(name),
                head_committed_at=self.head.get(name, WHEN),
                latest_tag_at=await self.latest_tag_at(org, name),
                latest_release_at=await self.latest_release_at(org, name),
                dependabot_config=cfg_text if cfg_status == 200 else None,
            )
        return out


def _sections(org_report: OrgReport) -> dict[SignalType, SignalSection]:
    return {s.signal: s for s in org_report.sections}


async def test_collect_org_end_to_end() -> None:
    report = await collect.collect_org(
        FakeClient(),
        OrgConfig(name="o"),
        ReportConfig(),
        generated_at=WHEN,
    )
    # The fork is excluded; two repos remain in scope.
    assert report.repo_count == 2
    sections = _sections(report)

    # dependamerge has a critical CodeQL alert -> CodeQL offender.
    codeql = sections[SignalType.CODEQL]
    assert [s.repo.name for s in codeql.offenders] == ["dependamerge"]
    assert codeql.offenders[0].counts.critical == 1
    # git-configure-action has CodeQL enabled, no alerts -> contributes to clean.
    assert codeql.clean_count == 1

    # dependamerge has scorecard 8.2 -> offender; git-configure-action 404 -> nag.
    scorecard = sections[SignalType.SCORECARD]
    assert scorecard.offenders[0].score == 8.2
    assert "git-configure-action" in [r.name for r in scorecard.nag_repos]

    # The zizmor ruleset covers both repos, so neither is nagged for zizmor
    # even though zizmor is not in their per-repo analyses tools.
    zizmor = sections[SignalType.ZIZMOR]
    assert zizmor.nag_repos == []
    assert zizmor.clean_count == 2


class _Phases:
    """A CollectProgress that records what the collection told it."""

    def __init__(self) -> None:
        self.phases: list[tuple[str, int | None]] = []
        self.ticks: dict[str, int] = {}
        self.notices: list[str | None] = []

    def phase(self, name: str, *, repos: int | None = None) -> None:
        self.phases.append((name, repos))
        self.ticks[name] = 0

    def repo_done(self) -> None:
        self.ticks[self.phases[-1][0]] += 1

    def notice(self, text: str | None) -> None:
        self.notices.append(text)

    def store_synced(self, summary: object) -> None:
        return None


async def test_collect_org_names_its_phases_in_order() -> None:
    progress = _Phases()
    await collect.collect_org(
        FakeClient(),
        OrgConfig(name="o"),
        ReportConfig(),
        generated_at=WHEN,
        extras=collect.CollectExtras(progress=progress),
    )
    assert progress.phases == [
        ("listing repositories", None),
        ("sweeping alerts, gating signals and prefetching (GraphQL)", None),
        ("probing repositories", 2),
        ("posture, scan health, authors and workflow runs", 2),
        ("building tables", None),
    ]
    # The per-repository phases tick once per repository, the others never.
    assert progress.ticks == {
        "listing repositories": 0,
        "sweeping alerts, gating signals and prefetching (GraphQL)": 0,
        "probing repositories": 2,
        "posture, scan health, authors and workflow runs": 2,
        "building tables": 0,
    }
    # No run store was given, so no sync and no first-time notice.
    assert progress.notices == []


async def test_collect_org_gates_unsupported_aislop() -> None:
    # The default fake has no aislop evidence anywhere (no alerts, no ruleset,
    # no analyses), so feature gating skips the signal: its section is marked
    # skipped, and no repository is classified (or nagged) for it.
    report = await collect.collect_org(
        FakeClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    aislop = _sections(report)[SignalType.AISLOP]
    assert aislop.skipped is True
    assert aislop.offenders == []
    assert aislop.nag_repos == []
    assert aislop.clean_count == 0
    # Supported signals are untouched.
    assert _sections(report)[SignalType.ZIZMOR].skipped is False


async def test_collect_org_gating_disabled_probes_everything() -> None:
    # report.gating=false restores the old behaviour: aislop is probed per
    # repo, found nowhere, and every in-scope repo is nagged.
    report = await collect.collect_org(
        FakeClient(),
        OrgConfig(name="o"),
        ReportConfig(gating=False),
        generated_at=WHEN,
    )
    aislop = _sections(report)[SignalType.AISLOP]
    assert aislop.skipped is False
    assert {r.name for r in aislop.nag_repos} == {
        "dependamerge",
        "git-configure-action",
    }


async def test_collect_org_aislop_supported_via_alert_evidence() -> None:
    # One aislop alert in the org sweep is support evidence: the signal is
    # collected normally and the alerting repo becomes an offender.
    class AislopClient(FakeClient):
        def __init__(self) -> None:
            super().__init__()
            self.bulk["code-scanning"].append(
                {
                    "repository": {"name": "dependamerge"},
                    "tool": {"name": "aislop"},
                    "rule": {"security_severity_level": None, "severity": "note"},
                }
            )
            self.tools["dependamerge"] = {"CodeQL", "Scorecard", "aislop"}

    report = await collect.collect_org(
        AislopClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    aislop = _sections(report)[SignalType.AISLOP]
    assert aislop.skipped is False
    assert [s.repo.name for s in aislop.offenders] == ["dependamerge"]
    assert aislop.offenders[0].counts.low == 1  # note -> low


async def test_collect_org_groups_alerts_by_repo() -> None:
    report = await collect.collect_org(
        FakeClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    scorecard = _sections(report)[SignalType.SCORECARD]
    # dependamerge Scorecard offender carries its high finding.
    dep = next(s for s in scorecard.offenders if s.repo.name == "dependamerge")
    assert dep.counts.high == 1
    assert dep.state is RepoState.OFFENDER


async def test_collect_org_degrades_failed_sweep_to_unknown() -> None:
    # When the dependabot org-bulk sweep is unreadable (403), enabled repos
    # with a zero count must be reported as unknown rather than clean.
    class DegradedClient(FakeClient):
        async def org_bulk_alerts(self, org: str, kind: str) -> tuple[int, list[dict]]:
            if kind == "dependabot":
                return 403, []
            return 200, self.bulk[kind]

        async def dependabot_enabled(self, org: str, repo: str) -> bool | None:
            return True  # enabled everywhere, so only the sweep status matters

    report = await collect.collect_org(
        DegradedClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    dependabot = _sections(report)[SignalType.DEPENDABOT]
    assert dependabot.offenders == []
    assert dependabot.clean_count == 0  # nothing is asserted clean
    assert dependabot.unknown_count > 0
    # The malware table reads the same sweep and nothing came back, so it
    # asserts nothing clean either: every in-scope repository is unknown.
    malware = report.malware_findings
    assert malware is not None
    assert malware.rows == []
    assert (malware.fail_count, malware.pass_count, malware.unknown_count) == (
        0,
        0,
        2,
    )


async def test_collect_org_keeps_malware_from_a_partial_sweep() -> None:
    # A later page of the Dependabot sweep failed: the pager keeps the alerts
    # from earlier pages under the failing status. The malware among them is
    # still listed and fails its repository; the rest are unknown, not clean.
    class PartialClient(FakeClient):
        async def org_bulk_alerts(self, org: str, kind: str) -> tuple[int, list[dict]]:
            if kind == "dependabot":
                return 502, [
                    {
                        "repository": {"name": "git-configure-action"},
                        "dependency": {"package": {"name": "evil-pkg"}},
                        "security_advisory": {
                            "classification": "malware",
                            "severity": "critical",
                        },
                    }
                ]
            return 200, self.bulk[kind]

        async def dependabot_enabled(self, org: str, repo: str) -> bool | None:
            return True

    report = await collect.collect_org(
        PartialClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    malware = report.malware_findings
    assert malware is not None
    assert [(r.repo.name, r.cells[0]) for r in malware.rows] == [
        ("git-configure-action", "evil-pkg")
    ]
    assert (malware.fail_count, malware.pass_count, malware.unknown_count) == (
        1,
        0,
        1,
    )


async def test_collect_org_attaches_malware_findings_from_the_sweep() -> None:
    # Malware alerts are filtered out of the Dependabot sweep the signal
    # already read; a general (vulnerability) alert is not malware.
    class MalwareClient(FakeClient):
        def __init__(self) -> None:
            super().__init__()
            self.bulk["dependabot"] = [
                {
                    "repository": {"name": "dependamerge"},
                    "security_advisory": {
                        "classification": "general",
                        "severity": "high",
                    },
                },
                {
                    "repository": {"name": "git-configure-action"},
                    "html_url": "https://github.com/o/git-configure-action/security/dependabot/1",
                    "created_at": "2026-06-06T09:00:00Z",
                    "dependency": {
                        "package": {"name": "evil-pkg", "ecosystem": "npm"},
                        "manifest_path": "package-lock.json",
                    },
                    "security_advisory": {
                        "classification": "malware",
                        "severity": "critical",
                    },
                },
            ]

    report = await collect.collect_org(
        MalwareClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    malware = report.malware_findings
    assert malware is not None
    assert malware.title == "Dependabot: Malware Findings"
    assert [(r.repo.name, r.cells) for r in malware.rows] == [
        (
            "git-configure-action",
            ("evil-pkg", "npm", "package-lock.json", "critical", "10 days"),
        )
    ]
    assert (malware.fail_count, malware.pass_count, malware.unknown_count) == (
        1,
        1,
        0,
    )
    # A populated malware table holds its priority-band slot.
    assert report.section_order.index(CategoryKey.MALWARE_FINDINGS) < (
        report.section_order.index(CategoryKey.RELEASES)
    )


async def test_collect_org_flags_incomplete_repo_listing() -> None:
    # A non-200 repository listing must mark the org report partial so the
    # renderers can warn that repositories may be missing.
    class PartialListClient(FakeClient):
        async def list_org_repos(self, org: str) -> tuple[int, list[Repo]]:
            return 403, self.repos  # truncated/forbidden listing

    report = await collect.collect_org(
        PartialListClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert report.partial is True


async def test_collect_org_complete_listing_is_not_partial() -> None:
    report = await collect.collect_org(
        FakeClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert report.partial is False


async def test_collect_org_tracks_explicitly_excluded_repos() -> None:
    # A repo named in the org exclude list is removed from scope but tracked as
    # explicitly excluded (distinct from the fork dropped by default scoping).
    report = await collect.collect_org(
        FakeClient(),
        OrgConfig(name="o", exclude=("git-configure-action",)),
        ReportConfig(),
        generated_at=WHEN,
    )
    assert [r.name for r in report.excluded_repos] == ["git-configure-action"]
    # It is out of scope, so it is not analysed or nagged.
    assert report.repo_count == 1  # only dependamerge remains (fork also dropped)
    for section in report.sections:
        assert "git-configure-action" not in [r.name for r in section.nag_repos]


class UnreadableRulesetClient(FakeClient):
    """An organisation whose rulesets the token cannot read."""

    ruleset_status = 404

    async def org_workflow_rulesets(self, org: str) -> tuple[int, list[dict]]:
        return self.ruleset_status, []


def _ruleset_logs(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if "org rulesets" in r.getMessage()]


async def test_collect_org_missing_ruleset_permission_is_not_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Reading org rulesets needs an org-admin permission that the documented
    # minimal tokens deliberately omit, and GitHub answers 404 (not 403) for a
    # token without it. That is the expected, supported configuration, so it
    # must not be reported as a WARNING implying a broken deployment.
    with caplog.at_level(logging.INFO, logger="github_security_report.collect.org"):
        await collect.collect_org(
            UnreadableRulesetClient(),
            OrgConfig(name="o"),
            ReportConfig(),
            generated_at=WHEN,
        )
    records = _ruleset_logs(caplog)
    assert [r.levelno for r in records] == [logging.INFO]
    assert "optional org-admin permission" in records[0].getMessage()


@pytest.mark.parametrize("status", [401, 500])
async def test_collect_org_unexpected_ruleset_failure_still_warns(
    status: int, caplog: pytest.LogCaptureFixture
) -> None:
    # Neither a bad or expired credential (401) nor a server error (5xx) is the
    # documented "token lacks the optional permission" path, so both keep
    # warning: each is a genuine fault worth surfacing.
    class ServerErrorClient(UnreadableRulesetClient):
        ruleset_status = status

    with caplog.at_level(logging.INFO, logger="github_security_report.collect.org"):
        await collect.collect_org(
            ServerErrorClient(),
            OrgConfig(name="o"),
            ReportConfig(),
            generated_at=WHEN,
        )
    records = _ruleset_logs(caplog)
    assert [r.levelno for r in records] == [logging.WARNING]
    assert "unexpectedly" in records[0].getMessage()


async def test_collect_org_readable_rulesets_log_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.INFO, logger="github_security_report.collect.org"):
        await collect.collect_org(
            FakeClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
        )
    assert _ruleset_logs(caplog) == []


class FakeRepoClient:
    """Per-repo client stand-in modelling the dependamerge fork mixed state."""

    async def get_repo(self, org: str, repo: str) -> Repo | None:
        if repo == "missing":
            return None
        return _repo(repo)

    async def code_scanning_tool_reads(
        self, org: str, repo: str, tools: tuple[str, ...] | None = None
    ) -> ToolReads:
        return ToolReads(200, {"CodeQL", "Scorecard"})

    async def repo_code_scanning_alerts(
        self, org: str, repo: str
    ) -> tuple[int, list[dict]]:
        return 200, [_cs_alert(repo, "CodeQL", "high")]

    async def repo_secret_scanning(self, org: str, repo: str) -> tuple[int, int, int]:
        return 404, 404, 0  # disabled on the fork

    async def dependabot_enabled(self, org: str, repo: str) -> bool | None:
        return False  # disabled on the fork

    async def repo_dependabot_alerts(
        self, org: str, repo: str
    ) -> tuple[int, list[dict]]:
        return 200, []

    async def repo_branch_rules(
        self, org: str, repo: str, branch: str
    ) -> tuple[int, list[dict]]:
        # zizmor is enforced for this repo via an inherited org ruleset.
        return 200, [
            {
                "type": "workflows",
                "parameters": {
                    "workflows": [{"path": ".github/workflows/zizmor.yaml"}]
                },
            }
        ]

    async def scorecard_score(self, org: str, repo: str) -> tuple[int, float | None]:
        return 200, 6.1


async def test_collect_repo_mixed_state() -> None:
    repo, signals = await collect.collect_repo(FakeRepoClient(), "o", "dependamerge")
    assert repo is not None
    by_signal = {s.signal: s for s in signals}
    assert (
        by_signal[SignalType.CODEQL].state is RepoState.OFFENDER
    )  # a high CodeQL alert
    assert by_signal[SignalType.SECRET_SCANNING].state is RepoState.NAG  # 404 disabled
    assert by_signal[SignalType.DEPENDABOT].state is RepoState.NAG  # disabled
    assert by_signal[SignalType.SCORECARD].score == 6.1
    # zizmor is enforced via the branch ruleset, so it is clean (enabled, no
    # zizmor findings) rather than nagged.
    assert by_signal[SignalType.ZIZMOR].state is RepoState.CLEAN


async def test_collect_repo_malformed_fuzz_probe_keeps_codeql() -> None:
    # The fuzz probe answered with a malformed body: fuzz is unknown, and
    # the CodeQL alerts are still read, so the CI gate still sees them.
    class MalformedFuzzClient(FakeRepoClient):
        async def code_scanning_tool_reads(
            self, org: str, repo: str, tools: tuple[str, ...] | None = None
        ) -> ToolReads:
            fuzz = frozenset({"fuzz"})
            return ToolReads(200, {"CodeQL"}, unread=fuzz, malformed=fuzz)

    repo, signals = await collect.collect_repo(
        MalformedFuzzClient(), "o", "dependamerge"
    )
    assert repo is not None
    by_signal = {s.signal: s for s in signals}
    assert by_signal[SignalType.CODEQL].state is RepoState.OFFENDER
    assert by_signal[SignalType.FUZZ].state is RepoState.UNKNOWN


async def test_collect_repo_unreadable_returns_none() -> None:
    repo, signals = await collect.collect_repo(FakeRepoClient(), "o", "missing")
    assert repo is None
    assert signals == []


async def test_collect_repo_secret_read_failure_is_unknown() -> None:
    # A non-200 secret-scanning read that returns an empty count must not be
    # reported as an authoritative zero (clean); it degrades to unknown.
    class SecretFailClient(FakeRepoClient):
        async def repo_secret_scanning(
            self, org: str, repo: str
        ) -> tuple[int, int, int]:
            return 200, 500, 0  # enabled, transient read failure, empty count

    repo, signals = await collect.collect_repo(SecretFailClient(), "o", "dependamerge")
    assert repo is not None
    by_signal = {s.signal: s for s in signals}
    assert by_signal[SignalType.SECRET_SCANNING].state is RepoState.UNKNOWN


async def test_collect_repo_partial_secret_read_with_alerts_is_offender() -> None:
    # Repo scope has no separate enablement probe, so the secret-scanning read
    # reports its two statuses apart. Conflating them would let the forbidden
    # half of a two-pass sweep classify a repository whose other half found
    # alerts as "insufficient permission" -- hiding a known leak behind a
    # permissions error, which is the worst possible way to be wrong here.
    class PartialSecretClient(FakeRepoClient):
        async def repo_secret_scanning(
            self, org: str, repo: str
        ) -> tuple[int, int, int]:
            return 200, 403, 2  # readable endpoint, forbidden half, 2 alerts

    repo, signals = await collect.collect_repo(
        PartialSecretClient(), "o", "dependamerge"
    )
    assert repo is not None
    by_signal = {s.signal: s for s in signals}
    assert by_signal[SignalType.SECRET_SCANNING].state is RepoState.OFFENDER


async def test_collect_repo_honours_custom_ruleset_workflows() -> None:
    # A custom keyword mapping that does not match the ruleset's zizmor.yaml
    # path means the ruleset no longer counts as enabling zizmor, so the repo
    # is nagged instead of clean. Confirms report.ruleset_workflows is honoured
    # in repo mode (not just the built-in default).
    repo, signals = await collect.collect_repo(
        FakeRepoClient(),
        "o",
        "dependamerge",
        ruleset_workflows={"zizmor": "no-such-keyword"},
    )
    assert repo is not None
    by_signal = {s.signal: s for s in signals}
    assert by_signal[SignalType.ZIZMOR].state is RepoState.NAG


class PostureClient(FakeClient):
    """A fake whose Dependabot posture and release/tag probes vary by repo."""

    def __init__(self) -> None:
        super().__init__()
        # git-configure-action has Dependabot alerts disabled; the others on.
        self._alerts = {"dependamerge": True, "git-configure-action": False}
        self._security_updates = {"dependamerge": True, "git-configure-action": False}
        # Private vulnerability reporting: on for dependamerge, off for
        # git-configure-action (so the PVR table has exactly one offender).
        self._pvr = {"dependamerge": True, "git-configure-action": False}
        # Auto-merge: same split, so the Auto-merge table has one offender too.
        self.auto_merge = {"dependamerge": True, "git-configure-action": False}
        # Code Quality: on for dependamerge (Python); off for
        # git-configure-action, whose Linguist languages include Go.
        self.languages = {
            "dependamerge": ("Python",),
            "git-configure-action": ("Go", "Shell"),
        }
        self.code_quality = {
            "dependamerge": CodeQualitySetup(
                configured=True, languages=frozenset({"python"})
            ),
        }
        self._configs = {
            "dependamerge": (
                200,
                "version: 2\nupdates:\n  - package-ecosystem: pip\n",
            ),
        }

    async def dependabot_enabled(self, org: str, repo: str) -> bool | None:
        return self._alerts.get(repo, True)

    async def automated_security_fixes(self, org: str, repo: str) -> bool | None:
        return self._security_updates.get(repo, True)

    async def private_vulnerability_reporting(self, org: str, repo: str) -> bool | None:
        return self._pvr.get(repo, True)

    async def dependabot_config(self, org: str, repo: str) -> tuple[int, str]:
        return self._configs.get(repo, (404, ""))

    async def latest_release_at(self, org: str, repo: str) -> dt.datetime | None:
        return WHEN - dt.timedelta(days=100)

    async def latest_tag_at(self, org: str, repo: str) -> dt.datetime | None:
        return None


async def test_collect_org_attaches_dependabot_tables_and_releases() -> None:
    # Mark the repos old enough to qualify for the Releases/Tagging table.
    class AgedPostureClient(PostureClient):
        def __init__(self) -> None:
            super().__init__()
            old = WHEN - dt.timedelta(days=400)
            self.repos = [
                _repo("dependamerge"),
                _repo("git-configure-action"),
            ]
            self.repos = [
                Repo(r.name, r.full_name, r.html_url, created_at=old)
                for r in self.repos
            ]

    report = await collect.collect_org(
        AgedPostureClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    titles = [t.title for t in report.dependabot_tables]
    assert titles == [
        "Dependabot: Alerts Enabled",
        "Dependabot: Security Updates",
        "Dependabot: Cooldown Settings",
    ]

    alerts = report.dependabot_tables[0]
    assert [r.repo.name for r in alerts.rows] == ["git-configure-action"]

    security_updates = report.dependabot_tables[1]
    assert [r.repo.name for r in security_updates.rows] == ["git-configure-action"]

    cooldown = report.dependabot_tables[2]
    assert [r.repo.name for r in cooldown.rows] == ["dependamerge"]  # pip, no cooldown

    # The Dependabot signal nag is moved into the alerts enablement sub-table.
    dependabot = _sections(report)[SignalType.DEPENDABOT]
    assert dependabot.nag_repos == []

    assert report.releases is not None
    # Both repos qualify (old, no tag, stale release) and appear.
    assert {r.repo.name for r in report.releases.rows} == {
        "dependamerge",
        "git-configure-action",
    }

    # The Mutable Releases section is attached (no release data in this fake, so
    # it reports nothing flagged).
    assert report.mutable_releases is not None
    assert report.mutable_releases.title == "Mutable Releases"
    assert report.mutable_releases.rows == []

    # Private Vulnerability Reporting is always collected and attached; the
    # PostureClient fake reports it disabled for git-configure-action only, so
    # that repository is the single offender.
    pvr = report.private_vulnerability_reporting
    assert pvr is not None
    assert pvr.title == "Private Vulnerability Reporting"
    assert [r.repo.name for r in pvr.rows] == ["git-configure-action"]
    assert (pvr.fail_count, pvr.pass_count) == (1, 1)

    # Auto-merge rides the batched GraphQL prefetch rather than a probe of its
    # own, so this also confirms the flag survives that route into the table.
    auto_merge = report.auto_merge
    assert auto_merge is not None
    assert auto_merge.title == "Auto-merge"
    assert [r.repo.name for r in auto_merge.rows] == ["git-configure-action"]
    assert (auto_merge.fail_count, auto_merge.pass_count) == (1, 1)

    quality = report.code_quality
    assert quality is not None
    assert [(r.repo.name, r.cells) for r in quality.rows] == [
        ("git-configure-action", ("Disabled", "go", "go"))
    ]
    assert (quality.fail_count, quality.pass_count) == (1, 1)
    assert quality.notes == ("Enabled by language: python 1/1 \u00b7 go 0/1",)


@pytest.mark.parametrize(
    ("languages", "expected"),
    [
        # Only a repository holding a Code Quality language is asked.
        (
            {"dependamerge": ("Python", "Shell"), "git-configure-action": ("Shell",)},
            ["dependamerge"],
        ),
        # A repository with no languages, or whose languages could not be read,
        # is never asked.
        ({"dependamerge": ()}, []),
    ],
)
async def test_collect_org_reads_code_quality_only_where_it_applies(
    languages: dict[str, tuple[str, ...]], expected: list[str]
) -> None:
    client = FakeClient()
    client.languages = languages
    await collect.collect_org(
        client, OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert client.code_quality_reads == expected


async def test_collect_org_code_quality_exclude_drops_the_repo_from_that_table() -> (
    None
):
    # git-configure-action is Code Quality's one offender (Go, not configured)
    # and Auto-merge's too. Excluding it from Code Quality alone must leave
    # Auto-merge still reporting it, keep it out of the remediation plan, and
    # record it as excluded for that category, after the organisation's own
    # exclusions, so the footer can list it.
    client = PostureClient()
    client.repos.append(_repo("zz-template"))
    report = await collect.collect_org(
        client,
        OrgConfig(name="o", exclude=("zz-template",)),
        ReportConfig(
            categories={
                CategoryKey.CODE_QUALITY.value: CategoryToggle(
                    exclude=(re.compile("^git-", re.IGNORECASE),)
                )
            }
        ),
        generated_at=WHEN,
    )
    quality = report.code_quality
    assert quality is not None
    assert quality.rows == []
    assert (quality.fail_count, quality.pass_count) == (0, 1)
    assert quality.notes == ("Enabled by language: python 1/1",)
    assert report.code_quality_writes == {}
    assert [r.name for r in report.excluded_for(CategoryKey.CODE_QUALITY)] == [
        "git-configure-action",
        "zz-template",
    ]
    # Only that category's list changed.
    assert [r.name for r in report.excluded_repos] == ["zz-template"]
    assert [r.name for r in report.excluded_for(CategoryKey.AUTO_MERGE)] == [
        "zz-template"
    ]
    assert report.auto_merge is not None
    assert [r.repo.name for r in report.auto_merge.rows] == ["git-configure-action"]


async def test_collect_org_code_quality_exclude_matching_nothing_leaves_baseline() -> (
    None
):
    # A list that drops no repository gives the category no exclusions of its
    # own, so a conditional-hide footer still sees it matching the baseline.
    report = await collect.collect_org(
        PostureClient(),
        OrgConfig(name="o"),
        ReportConfig(
            categories={
                CategoryKey.CODE_QUALITY.value: CategoryToggle(
                    exclude=(re.compile("^test-"),)
                )
            }
        ),
        generated_at=WHEN,
    )
    assert CategoryKey.CODE_QUALITY not in report.category_excluded
    assert report.code_quality is not None
    assert [r.repo.name for r in report.code_quality.rows] == ["git-configure-action"]


async def test_collect_org_exclude_tests_is_a_class_of_its_own() -> None:
    # A category's exclude_tests list drops the repository exactly as exclude
    # does, but records it as a test exclusion, leaving the general list at
    # the organisation's baseline.
    report = await collect.collect_org(
        PostureClient(),
        OrgConfig(name="o"),
        ReportConfig(
            categories={
                CategoryKey.CODE_QUALITY.value: CategoryToggle(
                    exclude_tests=(re.compile("^git-"),)
                )
            }
        ),
        generated_at=WHEN,
    )
    assert report.code_quality is not None
    assert report.code_quality.rows == []
    assert report.code_quality_writes == {}
    assert [r.name for r in report.excluded_tests_for(CategoryKey.CODE_QUALITY)] == [
        "git-configure-action"
    ]
    assert report.excluded_for(CategoryKey.CODE_QUALITY) == []
    assert CategoryKey.CODE_QUALITY not in report.category_excluded
    assert report.excluded_tests_for(CategoryKey.AUTO_MERGE) == []


async def test_collect_org_report_wide_lists_reach_every_category() -> None:
    # The report-wide lists narrow the signal sections, the nested Dependabot
    # sub-tables and the standalone tables alike. They are the baseline, so
    # no category records a list of its own.
    report = await collect.collect_org(
        PostureClient(),
        OrgConfig(name="o"),
        ReportConfig(exclude_tests=(re.compile("^git-"),)),
        generated_at=WHEN,
    )
    sections = _sections(report)
    assert sections[SignalType.CODEQL].clean_count == 0
    assert "git-configure-action" not in [
        r.name for r in sections[SignalType.SCORECARD].nag_repos
    ]
    names = {
        row.repo.name
        for table in report.dependabot_tables
        for row in table.rows
        if row.repo is not None
    }
    assert "git-configure-action" not in names
    assert report.auto_merge is not None
    assert report.auto_merge.rows == []
    assert report.code_quality is not None
    assert report.code_quality.rows == []
    assert [r.name for r in report.excluded_tests_default] == ["git-configure-action"]
    assert report.category_excluded == {}
    assert report.category_excluded_tests == {}
    assert report.baseline_excluded == []


async def test_collect_org_a_repository_matching_both_lists_is_a_test() -> None:
    report = await collect.collect_org(
        PostureClient(),
        OrgConfig(name="o"),
        ReportConfig(
            exclude=(re.compile("^git-"),), exclude_tests=(re.compile("configure"),)
        ),
        generated_at=WHEN,
    )
    assert [r.name for r in report.excluded_tests_default] == ["git-configure-action"]
    assert report.baseline_excluded == []
    assert report.excluded_for(CategoryKey.AUTO_MERGE) == []


async def test_collect_org_selected_repositories_are_opted_in() -> None:
    # Naming a repository for the run (remediate --repos) opts it into every
    # category, so it is a row and a remediation target despite the lists.
    report = await collect.collect_org(
        PostureClient(),
        OrgConfig(name="o"),
        ReportConfig(
            exclude_tests=(re.compile("^git-"),),
            categories={
                CategoryKey.CODE_QUALITY.value: CategoryToggle(
                    exclude=(re.compile("^git-"),)
                )
            },
        ),
        generated_at=WHEN,
        selected=[_repo("git-configure-action")],
    )
    assert report.auto_merge is not None
    assert [r.repo.name for r in report.auto_merge.rows] == ["git-configure-action"]
    assert report.code_quality is not None
    assert [r.repo.name for r in report.code_quality.rows] == ["git-configure-action"]
    assert report.excluded_tests_default == []
    assert report.category_excluded == {}


async def test_collect_org_omits_the_personal_queue_without_a_person() -> None:
    # A bot or App token has no inbox, so an "Assigned to Me" section reporting
    # every repository clean would reassure the reader about a queue that does
    # not exist. The category is left uncollected instead, and no surface has to
    # know why it is missing.
    client = FakeClient()
    client.viewer = ""
    report = await collect.collect_org(
        client, OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert report.assigned_pull_requests is None
    # The objective table survives, keeping only the assignment row such a run
    # can stand behind. The assigned count remains readable as the totals row
    # minus that figure.
    assert report.pull_requests is not None
    assert report.pull_requests.footer_labels == (pulls.UNASSIGNED_ROW,)


async def test_collect_org_attaches_the_personal_queue_for_a_person() -> None:
    report = await collect.collect_org(
        FakeClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert report.assigned_pull_requests is not None
    assert report.pull_requests is not None
    assert report.pull_requests.footer_labels == pulls.ASSIGNMENT_ROWS


async def test_collect_org_attaches_both_personal_queues_for_a_person() -> None:
    report = await collect.collect_org(
        FakeClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert report.assigned_issues is not None
    assert report.assigned_issues.category.key is CategoryKey.GITHUB_ISSUES_ASSIGNED
    assert report.assigned_pull_requests is not None


async def test_collect_org_omits_both_personal_queues_without_a_person() -> None:
    client = FakeClient()
    client.viewer = ""
    report = await collect.collect_org(
        client, OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert report.assigned_issues is None
    assert report.assigned_pull_requests is None
    assert report.issues is not None


async def test_collect_org_without_author_tables_skips_assigned_issues() -> None:
    report = await collect.collect_org(
        FakeClient(),
        OrgConfig(name="o"),
        ReportConfig(),
        generated_at=WHEN,
        extras=collect.CollectExtras(author_tables=False),
    )
    assert report.assigned_issues is None


async def test_collect_org_carries_no_gap_for_a_complete_membership() -> None:
    report = await collect.collect_org(
        FakeClient(), OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert report.membership_gap is None


@pytest.mark.parametrize("gap", list(MembershipGap))
async def test_collect_org_carries_why_membership_was_unreadable(
    gap: MembershipGap,
) -> None:
    client = FakeClient()
    client.membership_gap = gap
    report = await collect.collect_org(
        client, OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert report.membership_gap is gap


async def test_collect_org_without_author_tables_skips_identity_reads() -> None:
    # Remediation acts on none of the author-aware tables, so collecting for it
    # must not read membership (and so cannot warn about it) or the viewer.
    client = FakeClient()
    client.membership_gap = MembershipGap.PERMISSION
    report = await collect.collect_org(
        client,
        OrgConfig(name="o"),
        ReportConfig(),
        generated_at=WHEN,
        extras=collect.CollectExtras(author_tables=False),
    )
    assert client.identity_reads == []
    assert report.issues is None
    assert report.pull_requests is None
    assert report.assigned_pull_requests is None
    assert report.membership_gap is None
    # The posture tables remediation does act on are still collected.
    assert report.private_vulnerability_reporting is not None


async def test_collect_org_reads_identity_once_for_the_report() -> None:
    client = FakeClient()
    await collect.collect_org(
        client, OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert sorted(client.identity_reads) == ["org_members", "viewer_login"]


async def test_collect_org_releases_exclude_and_min_age() -> None:
    class AgedPostureClient(PostureClient):
        def __init__(self) -> None:
            super().__init__()
            old = WHEN - dt.timedelta(days=400)
            young = WHEN - dt.timedelta(days=5)
            self.repos = [
                Repo("dependamerge", "o/dependamerge", "u", created_at=old),
                Repo(
                    "git-configure-action",
                    "o/git-configure-action",
                    "u",
                    created_at=young,
                ),
            ]

    report = await collect.collect_org(
        AgedPostureClient(),
        OrgConfig(name="o", releases_exclude=("dependamerge",)),
        ReportConfig(repo_min_age_days=28),
        generated_at=WHEN,
    )
    assert report.releases is not None
    # dependamerge is name-excluded; git-configure-action is too young -> empty.
    assert report.releases.rows == []


# --------------------------------------------------------------------------- #
# Fan-out that fails leaves nothing running
# --------------------------------------------------------------------------- #
async def test_gather_all_cancels_siblings_when_one_fails() -> None:
    # asyncio.gather would propagate the error while the slow sibling kept
    # running, so the caller could close the client and the run store under
    # it. The failing fan-out must take its siblings down first.
    cancelled = asyncio.Event()
    started = asyncio.Event()

    async def slow() -> str:
        started.set()
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return "never"

    async def failing() -> str:
        await started.wait()
        raise GraphBatchError("boom", status=500, splittable=False)

    with pytest.raises(GraphBatchError):
        await collect.gather_all(slow(), failing())
    assert cancelled.is_set()


async def test_gather_all_keeps_argument_order() -> None:
    async def value(v: int, delay: float) -> int:
        await asyncio.sleep(delay)
        return v

    assert await collect.gather_all(value(1, 0.02), value(2, 0.0)) == [1, 2]


# --------------------------------------------------------------------------- #
# Feature states the listing already carried
# --------------------------------------------------------------------------- #
class ProbeCountingClient(FakeClient):
    """Records which repositories the two listing-replaceable probes reach."""

    def __init__(self) -> None:
        super().__init__()
        self.secret_probed: list[str] = []
        self.updates_probed: list[str] = []

    async def secret_scanning_status(self, org: str, repo: str) -> int:
        self.secret_probed.append(repo)
        return 404

    async def automated_security_fixes(self, org: str, repo: str) -> bool | None:
        self.updates_probed.append(repo)
        return False


async def test_listing_feature_states_replace_the_probes() -> None:
    # A repository the listing described is never probed, and the report
    # reads the listing's answer; one it did not describe is probed as before.
    client = ProbeCountingClient()
    told = Repo(
        "told",
        "o/told",
        "https://github.com/o/told",
        secret_scanning=True,
        security_updates=True,
    )
    mute = _repo("mute")
    report = await collect.collect_org(
        client,
        OrgConfig(name="o"),
        ReportConfig(),
        generated_at=WHEN,
        selected=[told, mute],
    )
    assert client.secret_probed == ["mute"]
    assert client.updates_probed == ["mute"]
    secret = next(s for s in report.sections if s.signal is SignalType.SECRET_SCANNING)
    # "told" has secret scanning on (clean); "mute" was probed and found off.
    assert [r.name for r in secret.nag_repos] == ["mute"]
    updates = next(
        t
        for t in report.dependabot_tables
        if t.category.key is CategoryKey.DEPENDABOT_UPDATES_ENABLED
    )
    assert [row.repo.name for row in updates.rows] == ["mute"]
    assert [r.name for r in updates.pass_repos] == ["told"]


# --------------------------------------------------------------------------- #
# Adaptive GraphQL prefetch batching
# --------------------------------------------------------------------------- #
class BatchLimitedClient(FakeClient):
    """A GitHub whose GraphQL endpoint cannot finish a query above ``limit``.

    Models the real failure mode: GitHub bounds per-query execution time, so a
    query carrying too many aliased repositories fails as a whole (a 502 from
    the edge, after the transport's own retries) while the same repositories
    read fine in smaller batches. ``batches`` records the size of every query
    issued, so a test can see the batching policy rather than only its
    outcome; ``read`` records every repository a query returned. ``events``
    interleaves each query (``("query", size)``) with each size the collector
    learned from a failure (``("learned", size)``, fed by :func:`_learning`),
    so a test can check what was issued *after* a failure was observed.
    ``splittable`` is what the client would have decided from the response;
    it defaults to the size-failure reading.
    """

    def __init__(
        self,
        repo_count: int,
        *,
        limit: int,
        status: int = 502,
        splittable: bool = True,
        reason: str | None = None,
    ) -> None:
        super().__init__()
        self.repos = [_repo(f"repo-{i:02d}") for i in range(repo_count)]
        self.limit = limit
        self.status = status
        self.splittable = splittable
        self.reason = reason
        self.batches: list[int] = []
        self.read: list[str] = []
        self.events: list[tuple[str, int]] = []

    async def repo_graph_batch(
        self, org: str, names: list[str]
    ) -> dict[str, RepoGraphData]:
        self.batches.append(len(names))
        self.events.append(("query", len(names)))
        if len(names) > self.limit:
            raise GraphBatchError(
                f"GraphQL prefetch for {org} failed with HTTP {self.status}",
                status=self.status,
                splittable=self.splittable,
                reason=self.reason,
            )
        self.read.extend(names)
        return await super().repo_graph_batch(org, names)


class _Learned(logging.Handler):
    """Feeds each size the prefetch learned from a failure into ``events``."""

    def __init__(self, events: list[tuple[str, int]]) -> None:
        super().__init__(logging.WARNING)
        self.events = events

    def emit(self, record: logging.LogRecord) -> None:
        assert isinstance(record.args, tuple)
        learned = record.args[-1]
        assert isinstance(learned, int)
        self.events.append(("learned", learned))


async def _collect_graph(
    client: BatchLimitedClient, *, batch_size: int
) -> dict[str, RepoGraphData]:
    graph: dict[str, RepoGraphData] = await collect_graph(
        client, "o", client.repos, batch_size=batch_size
    )
    return graph


async def _learning(
    client: BatchLimitedClient, *, batch_size: int
) -> dict[str, RepoGraphData]:
    """Run the prefetch with every learned batch size recorded in ``events``."""
    logger = logging.getLogger("github_security_report.collect.context")
    handler = _Learned(client.events)
    logger.addHandler(handler)
    try:
        return await _collect_graph(client, batch_size=batch_size)
    finally:
        logger.removeHandler(handler)


def _assert_policy(client: BatchLimitedClient, graph: dict[str, RepoGraphData]) -> None:
    """The halving policy, whatever order the concurrent queries ran in.

    Every repository is read exactly once and lands in the result in scope
    order; the learned size only ever shrinks; and once a failure has been
    observed, no query is issued above the size it taught.
    """
    names = [repo.name for repo in client.repos]
    assert sorted(client.read) == sorted(names)
    assert list(graph) == names
    learned = float("inf")
    for kind, size in client.events:
        if kind == "learned":
            assert size <= learned
            learned = size
        else:
            assert size <= learned


async def test_graph_batch_size_comes_from_the_report_config() -> None:
    client = BatchLimitedClient(10, limit=100)
    await collect.collect_org(
        client, OrgConfig(name="o"), ReportConfig(graph_batch=4), generated_at=WHEN
    )
    assert sorted(client.batches) == [2, 4, 4]


def test_graph_batch_module_constant_still_importable() -> None:
    # ``collect.GRAPH_BATCH`` was exported before the size became a setting.
    # Kept as a deprecated alias for the built-in default so existing
    # importers keep working, and pinned to the config default so the two
    # cannot drift apart.
    assert collect.GRAPH_BATCH == ReportConfig().graph_batch == 10
    assert "GRAPH_BATCH" in collect.__all__


async def test_graph_batch_halves_on_a_server_error_and_stays_halved(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # GitHub can finish a query of 5 repositories but not 10. The two batches
    # of 10 in flight together both fail and are re-queued at half the size;
    # the rest of this organisation's collection also uses the smaller size,
    # since a slow day at GitHub is a property of the collection rather than
    # of the one batch that happened to hit it first.
    client = BatchLimitedClient(23, limit=5)
    with caplog.at_level(
        logging.WARNING, logger="github_security_report.collect.context"
    ):
        graph = await _learning(client, batch_size=10)
    assert sorted(client.batches) == [3, 5, 5, 5, 5, 10, 10]
    _assert_policy(client, graph)
    assert not any(data.unreadable for data in graph.values())
    messages = [r.getMessage() for r in caplog.records]
    assert len(messages) == 2
    for message in messages:
        assert "HTTP 502" in message
        assert "batch of 10" in message and "batches of 5" in message


async def test_graph_batch_halves_repeatedly_down_to_one() -> None:
    # Only single-repository queries succeed: 6 -> 3 -> 1, then every
    # repository is read one at a time rather than the run aborting. The
    # second batch of 3 was already in flight when the first failed, which is
    # the bounded cost of running the queries concurrently.
    client = BatchLimitedClient(6, limit=1)
    graph = await _learning(client, batch_size=8)
    assert sorted(client.batches) == [1, 1, 1, 1, 1, 1, 3, 3, 6]
    _assert_policy(client, graph)


async def test_graph_batch_learned_size_never_grows_back() -> None:
    # Failures observed close together teach different sizes (8, 8, then 4
    # from the shorter tail batch); the smaller one wins and nothing larger
    # is issued once it has been learned.
    client = BatchLimitedClient(40, limit=3)
    graph = await _learning(client, batch_size=16)
    _assert_policy(client, graph)
    learned = [size for kind, size in client.events if kind == "learned"]
    assert learned[:3] == [8, 8, 4]
    assert learned[-1] == 2


async def test_graph_batch_of_one_that_still_fails_aborts() -> None:
    # A single-repository query GitHub still cannot answer is not a size
    # problem: the API is unusable, and aborting beats fabricating defaults.
    client = BatchLimitedClient(3, limit=0)
    with pytest.raises(GraphBatchError) as excinfo:
        await _collect_graph(client, batch_size=2)
    assert excinfo.value.status == 502
    assert sorted(client.batches) == [1, 2]


@pytest.mark.parametrize(
    ("status", "reason"), [(403, None), (429, None), (200, "rate limited")]
)
async def test_graph_batch_does_not_split_on_a_non_size_failure(
    status: int, reason: str | None
) -> None:
    # A permission error or an exhausted rate limit would fail identically at
    # any batch size, so splitting would only multiply the requests: the error
    # propagates from the first failure untouched, and nothing is re-issued.
    # The client marks these as not splittable, whatever HTTP status they
    # arrived with -- a GraphQL rate limit is an HTTP 200.
    client = BatchLimitedClient(
        6, limit=1, status=status, splittable=False, reason=reason
    )
    with pytest.raises(GraphBatchError) as excinfo:
        await _collect_graph(client, batch_size=3)
    assert excinfo.value.status == status
    assert client.batches == [3, 3]


async def test_graph_batch_splits_on_a_200_without_data() -> None:
    # GitHub also reports a timed-out query as HTTP 200 with a null ``data``
    # object, which the client surfaces with status 200: that is a size
    # failure too and must be split rather than aborted.
    client = BatchLimitedClient(4, limit=2, status=200)
    graph = await _learning(client, batch_size=4)
    assert sorted(client.batches) == [2, 2, 4]
    _assert_policy(client, graph)


async def test_graph_batch_log_names_the_reason_the_client_gave(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # A resource-limit failure arrives as HTTP 200, so "HTTP 200" in the log
    # would read as a success; the client's own phrase is used instead.
    client = BatchLimitedClient(
        4, limit=2, status=200, reason="resource limits exceeded"
    )
    with caplog.at_level(
        logging.WARNING, logger="github_security_report.collect.context"
    ):
        await _collect_graph(client, batch_size=4)
    assert "failed (resource limits exceeded)" in caplog.records[0].getMessage()


async def test_graph_batch_treats_a_zero_size_as_one() -> None:
    # The CLI and schema both refuse 0, so this is defence in depth: a batch of
    # nothing would otherwise loop forever without reading anything.
    client = BatchLimitedClient(2, limit=5)
    graph = await _collect_graph(client, batch_size=0)
    assert client.batches == [1, 1]
    assert len(graph) == 2


class GatedBatchClient(BatchLimitedClient):
    """A prefetch whose queries stay open until the test lets them finish.

    Records how many queries were in flight at once, and which were cancelled,
    so a test can see the concurrency bound and the abort behaviour rather
    than only the final result. ``fail_on`` names repositories whose batch
    fails at once, without waiting, with a non-splittable error.
    """

    def __init__(
        self, repo_count: int, *, fail_on: frozenset[str] = frozenset()
    ) -> None:
        super().__init__(repo_count, limit=repo_count)
        self.fail_on = fail_on
        self.release = asyncio.Event()
        self.in_flight = 0
        self.peak = 0
        self.cancelled = 0

    async def repo_graph_batch(
        self, org: str, names: list[str]
    ) -> dict[str, RepoGraphData]:
        if self.fail_on.intersection(names):
            raise GraphBatchError("forbidden", status=403, splittable=False)
        self.in_flight += 1
        self.peak = max(self.peak, self.in_flight)
        try:
            await self.release.wait()
        except asyncio.CancelledError:
            self.cancelled += 1
            raise
        finally:
            self.in_flight -= 1
        return await super().repo_graph_batch(org, names)


async def test_graph_prefetch_keeps_a_bounded_number_of_queries_in_flight() -> None:
    client = GatedBatchClient(100)
    task = asyncio.ensure_future(_collect_graph(client, batch_size=10))
    try:
        for _ in range(10):
            await asyncio.sleep(0)
        peak = client.peak
    finally:
        client.release.set()
        graph = await asyncio.wait_for(task, timeout=1)
    assert peak == GRAPH_PREFETCH_IN_FLIGHT
    _assert_policy(client, graph)


async def test_graph_prefetch_abort_cancels_the_queries_still_in_flight() -> None:
    # The second batch fails in a way no smaller query could fix. The run
    # aborts, and the sibling queries still waiting on GitHub are cancelled
    # rather than left running past the error.
    client = GatedBatchClient(40, fail_on=frozenset({"repo-12"}))
    with pytest.raises(GraphBatchError):
        await asyncio.wait_for(_collect_graph(client, batch_size=10), timeout=1)
    assert client.cancelled == GRAPH_PREFETCH_IN_FLIGHT - 1
    assert client.in_flight == 0
    assert client.read == []


# --------------------------------------------------------------------------- #
# CodeQL scan health
# --------------------------------------------------------------------------- #
_DEFAULT_KEY = "dynamic/github-code-scanning/codeql:analyze"
_ADVANCED_KEY = ".github/workflows/codeql.yml:analyze"


def _codeql_config(language: str, key: str, days_behind: int) -> CodeQLConfiguration:
    prefix = "" if key == _DEFAULT_KEY else f"{key}/build-mode:none"
    return CodeQLConfiguration(
        category=f"{prefix}/language:{language}",
        analysis_key=key,
        last_scan_at=WHEN - dt.timedelta(days=days_behind),
        language=language,
    )


class CodeQLHealthClient(FakeClient):
    """dependamerge swapped default setup for a Python-only workflow.

    git-configure-action went the other way: default setup is live and the old
    advanced workflow, now disabled, left its configuration behind.
    """

    def __init__(self) -> None:
        super().__init__()
        self.codeql = {
            "dependamerge": (
                _codeql_config("python", _ADVANCED_KEY, 0),
                _codeql_config("python", _DEFAULT_KEY, 91),
                _codeql_config("actions", _DEFAULT_KEY, 91),
            ),
            "git-configure-action": (
                _codeql_config("python", _ADVANCED_KEY, 101),
                _codeql_config("python", _DEFAULT_KEY, 1),
            ),
        }
        self.default_setup = {
            "dependamerge": DefaultSetup(
                configured=False, languages=frozenset({"actions", "python"})
            ),
            "git-configure-action": DefaultSetup(
                configured=True, languages=frozenset({"python"})
            ),
        }
        self.workflows = {
            ("git-configure-action", ".github/workflows/codeql.yml"): (
                "disabled_manually"
            ),
        }


async def test_collect_org_attaches_codeql_tables_beneath_the_codeql_signal() -> None:
    client = CodeQLHealthClient()
    report = await collect.collect_org(
        client, OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    stale, coverage = report.codeql_tables
    assert stale.category.key is CategoryKey.CODEQL_STALE_CONFIGURATIONS
    assert [(r.repo.name, r.cells[-1]) for r in stale.rows] == [
        ("git-configure-action", "Superseded by default setup; workflow disabled"),
        ("dependamerge", "Default setup disabled; orphaned"),
        ("dependamerge", "Default setup disabled; orphaned"),
    ]
    assert [(r.repo.name, r.cells[1]) for r in coverage.rows] == [
        ("dependamerge", "actions")
    ]
    # Workflow state is read only for a stale advanced configuration: never
    # for dependamerge's live workflow, never for a default configuration.
    assert client.workflow_reads == [
        ("git-configure-action", ".github/workflows/codeql.yml")
    ]
    # Both tables travel with the CodeQL signal rather than floating free.
    by_key = {item.key: item for item in layout.plan(report)}
    assert [t.category.key for t in by_key[CategoryKey.CODEQL].children] == [
        CategoryKey.CODEQL_STALE_CONFIGURATIONS,
        CategoryKey.CODEQL_LANGUAGE_COVERAGE,
    ]
    assert CategoryKey.CODEQL_STALE_CONFIGURATIONS not in by_key


async def test_collect_org_codeql_threshold_comes_from_the_report_config() -> None:
    # At 120 days nothing in the fake is stale, so no workflow is looked up.
    client = CodeQLHealthClient()
    report = await collect.collect_org(
        client,
        OrgConfig(name="o"),
        ReportConfig(codeql_stale_days=120),
        generated_at=WHEN,
    )
    stale, _coverage = report.codeql_tables
    assert stale.rows == []
    assert client.workflow_reads == []


async def test_collect_org_reads_codeql_on_each_repos_default_branch() -> None:
    # A repository on "master" must be read on refs/heads/master; reading
    # "main" would find no CodeQL there and drop it from both tables.
    class BranchRecordingClient(FakeClient):
        def __init__(self) -> None:
            super().__init__()
            self.repos = [
                Repo("old", "o/old", "u", default_branch="master"),
                Repo("new", "o/new", "u"),
            ]
            self.branches: dict[str, str] = {}

        async def codeql_configurations(
            self, org: str, repo: str, branch: str
        ) -> tuple[int, tuple[CodeQLConfiguration, ...]]:
            self.branches[repo] = branch
            return await super().codeql_configurations(org, repo, branch)

    client = BranchRecordingClient()
    await collect.collect_org(
        client, OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert client.branches == {"old": "master", "new": "main"}


async def test_collect_org_skips_workflow_reads_for_an_unreadable_history() -> None:
    # A partial analyses read leaves the repository unknown in both tables,
    # so looking up its workflows would spend requests on discarded data.
    class PartialHistoryClient(CodeQLHealthClient):
        async def codeql_configurations(
            self, org: str, repo: str, branch: str
        ) -> tuple[int, tuple[CodeQLConfiguration, ...]]:
            _status, configs = await super().codeql_configurations(org, repo, branch)
            return 502, configs

    client = PartialHistoryClient()
    await collect.collect_org(
        client, OrgConfig(name="o"), ReportConfig(), generated_at=WHEN
    )
    assert client.workflow_reads == []


# --------------------------------------------------------------------------- #
# Named repository selection (remediate --repos)
# --------------------------------------------------------------------------- #
async def test_collect_org_limited_to_named_repositories_reads_only_those() -> None:
    # A selection is collected as given, without listing the organisation
    # again, so only the selected repository reaches the per-repository
    # probes and the prefetch.
    class ProbeRecordingClient(CodeQLHealthClient):
        def __init__(self) -> None:
            super().__init__()
            self.probed: list[str] = []
            self.prefetched: list[str] = []

        async def codeql_configurations(
            self, org: str, repo: str, branch: str
        ) -> tuple[int, tuple[CodeQLConfiguration, ...]]:
            self.probed.append(repo)
            return await super().codeql_configurations(org, repo, branch)

        async def repo_graph_batch(
            self, org: str, names: list[str]
        ) -> dict[str, RepoGraphData]:
            self.prefetched.extend(names)
            return await super().repo_graph_batch(org, names)

    client = ProbeRecordingClient()
    report = await collect.collect_org(
        client,
        OrgConfig(name="o"),
        ReportConfig(),
        generated_at=WHEN,
        selected=[_repo("dependamerge")],
    )
    assert report.repo_count == 1
    assert client.probed == ["dependamerge"]
    assert client.prefetched == ["dependamerge"]


async def test_a_selected_run_does_not_list_the_organisation_again() -> None:
    # A second listing that came back incomplete could silently drop a
    # requested repository from a run that then reported nothing to do.
    class ListingCountingClient(FakeClient):
        listings = 0

        async def list_org_repos(self, org: str) -> tuple[int, list[Repo]]:
            self.listings += 1
            return 206, []  # would drop everything, were it consulted

    client = ListingCountingClient()
    report = await collect.collect_org(
        client,
        OrgConfig(name="o"),
        ReportConfig(),
        generated_at=WHEN,
        selected=[_repo("dependamerge")],
    )
    assert client.listings == 0
    assert (report.repo_count, report.partial) == (1, False)


async def test_check_named_repos_separates_in_scope_from_excluded() -> None:
    # A named repository the config excludes is reported with the reason, so
    # naming it cannot bring it back into a run.
    client = FakeClient()
    named = await collect.check_named_repos(
        client,
        OrgConfig(name="o", exclude=("git-configure-action",)),
        ReportConfig(),
        scope.parse_repo_selection(["dependamerge,git-configure-action,a-fork"]),
    )
    assert [r.name for r in named.in_scope] == ["dependamerge"]
    assert sorted((r.name, why) for r, why in named.excluded) == [
        ("a-fork", "fork"),
        ("git-configure-action", "explicitly excluded"),
    ]
    assert named.partial is False
