# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Tests for organisation feature gating of the workflow-driven signals."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping

from github_security_report import gating
from github_security_report.config import (
    DEFAULT_PUBLISHER_WORKFLOWS,
    DEFAULT_RULESET_WORKFLOWS,
)
from github_security_report.models import Repo, SignalType
from github_security_report.rulesets import WorkflowRuleset

# The fixed reference time every gate runs at, so the publisher window is
# deterministic.
NOW = dt.datetime(2026, 12, 4, 12, tzinfo=dt.UTC)


def _repo(name: str) -> Repo:
    return Repo(name, f"o/{name}", f"https://github.com/o/{name}")


def _cs_alert(tool: str) -> dict:
    return {"repository": {"name": "r"}, "tool": {"name": tool}}


def _zizmor_ruleset() -> WorkflowRuleset:
    return WorkflowRuleset(
        name="Zizmor scans",
        workflow_paths=(".github/workflows/zizmor.yaml",),
        include=("*",),
        exclude=(),
    )


class GateClient:
    """In-memory gate probe client."""

    def __init__(
        self,
        analyses: dict[str, set[str]] | None = None,
        scores: dict[str, float] | None = None,
        publishers: dict[str, dt.datetime] | None = None,
    ) -> None:
        self.analyses = analyses or {}
        self.scores = scores or {}
        # "<repo>:<file>" -> the time of the publisher's latest successful run.
        self.publishers = publishers or {}
        self.tool_probes: list[tuple[str, str]] = []
        self.score_probes: list[str] = []
        self.publisher_probes: list[tuple[str, str, dt.datetime]] = []

    async def code_scanning_tool_present(self, org: str, repo: str, tool: str) -> bool:
        self.tool_probes.append((repo, tool))
        return tool in self.analyses.get(repo, set())

    async def scorecard_score(self, org: str, repo: str) -> tuple[int, float | None]:
        self.score_probes.append(repo)
        if repo in self.scores:
            return 200, self.scores[repo]
        return 404, None

    async def publisher_recent_success(
        self, org: str, repo: str, workflow_file: str, since: dt.datetime
    ) -> bool:
        self.publisher_probes.append((repo, workflow_file, since))
        last = self.publishers.get(f"{repo}:{workflow_file}")
        return last is not None and last >= since

    def probed_tools(self) -> set[str]:
        return {tool for _, tool in self.tool_probes}


async def _gate(
    client: GateClient,
    repos: list[Repo],
    *,
    rulesets: list[WorkflowRuleset] | None = None,
    alerts: list[dict] | None = None,
    publishers: Mapping[str, str] = DEFAULT_PUBLISHER_WORKFLOWS,
) -> dict[SignalType, gating.GateResult]:
    return await gating.gate_signals(
        client,
        "o",
        repos,
        workflow_rulesets=rulesets or [],
        code_scanning_alerts=alerts or [],
        ruleset_workflows=DEFAULT_RULESET_WORKFLOWS,
        publisher_workflows=publishers,
        now=NOW,
    )


FUZZ_PUBLISHER = ".github:fuzz-sarif-publish.yaml"


async def test_alert_evidence_supports_without_probing() -> None:
    client = GateClient()
    alerts = [_cs_alert("aislop"), _cs_alert("zizmor"), _cs_alert("fuzz")]
    results = await _gate(client, [_repo("a")], alerts=alerts)
    assert results[SignalType.AISLOP].supported
    assert results[SignalType.ZIZMOR].supported
    assert results[SignalType.FUZZ].supported
    # zizmor/aislop/fuzz were decided for free; only Scorecard needed a probe.
    assert all(tool == "Scorecard" for _, tool in client.tool_probes)


async def test_ruleset_evidence_supports_zizmor() -> None:
    client = GateClient()
    results = await _gate(client, [_repo("a")], rulesets=[_zizmor_ruleset()])
    assert results[SignalType.ZIZMOR].supported
    assert results[SignalType.ZIZMOR].evidence == "org ruleset"
    # No aislop evidence anywhere -> skipped.
    assert not results[SignalType.AISLOP].supported


async def test_sampled_analyses_evidence_supports() -> None:
    client = GateClient(analyses={"b": {"aislop"}})
    results = await _gate(client, [_repo("a"), _repo("b")])
    assert results[SignalType.AISLOP].supported
    assert results[SignalType.AISLOP].evidence == "analyses on b"


async def test_external_scorecard_evidence_supports() -> None:
    client = GateClient(scores={"a": 7.5})
    results = await _gate(client, [_repo("a")])
    assert results[SignalType.SCORECARD].supported
    assert results[SignalType.SCORECARD].evidence == "external score for a"
    # The external API is a Scorecard-only fallback; aislop stays unsupported.
    assert not results[SignalType.AISLOP].supported


async def test_no_evidence_skips_every_gated_signal() -> None:
    results = await _gate(GateClient(), [_repo("a")])
    assert {s for s, r in results.items() if not r.supported} == set(
        gating.GATED_SIGNALS
    )


async def test_no_repos_means_no_probes_and_unsupported() -> None:
    client = GateClient()
    results = await _gate(client, [])
    assert client.tool_probes == []
    assert client.score_probes == []
    assert not any(r.supported for r in results.values())


async def test_sample_is_bounded() -> None:
    client = GateClient()
    repos = [_repo(f"r{i}") for i in range(50)]
    await _gate(client, repos)
    probed = {name for name, _ in client.tool_probes}
    assert len(probed) <= gating.SAMPLE_SIZE


async def test_sample_spans_later_repos() -> None:
    # r49 is the last repo; a first-N (or tail-excluding) sample would miss it,
    # but the endpoint-inclusive spread sample probes it and finds the tool.
    client = GateClient(analyses={"r49": {"aislop"}})
    repos = [_repo(f"r{i}") for i in range(50)]
    results = await _gate(client, repos)
    assert results[SignalType.AISLOP].supported
    assert results[SignalType.AISLOP].evidence == "analyses on r49"


def test_spread_sample_is_evenly_spaced_and_bounded() -> None:
    repos = [_repo(f"r{i}") for i in range(50)]
    sample = gating._spread_sample(repos, 10)
    # Endpoint-inclusive spacing always spans the first and last repo.
    assert [r.name for r in sample] == [
        f"r{i}" for i in (0, 5, 11, 16, 22, 27, 33, 38, 44, 49)
    ]
    assert sample[0].name == "r0"
    assert sample[-1].name == "r49"
    # Fewer repos than the sample size returns them all unchanged.
    assert gating._spread_sample(repos[:3], 10) == repos[:3]
    assert gating._spread_sample(repos, 0) == []


async def test_recent_publisher_run_supports_fuzz_without_sampling() -> None:
    client = GateClient(publishers={FUZZ_PUBLISHER: NOW - dt.timedelta(days=1)})
    results = await _gate(client, [_repo("a"), _repo("b")])
    assert results[SignalType.FUZZ].supported
    assert results[SignalType.FUZZ].evidence == (
        "publisher .github/fuzz-sarif-publish.yaml"
    )
    assert "fuzz" not in client.probed_tools()
    # The probe asks for runs inside the seven-day window.
    since = NOW - dt.timedelta(days=gating.PUBLISHER_MAX_AGE_DAYS)
    assert (".github", "fuzz-sarif-publish.yaml", since) in client.publisher_probes


async def test_publisher_run_finds_fuzz_the_sample_misses() -> None:
    # Regression: 139 repositories, fuzz analyses only on ones the spread
    # sample never picks, and no fuzz alert because every fuzzed repo is
    # clean. Without a publisher run the signal is lost to sampling luck.
    repos = [_repo(f"r{i:03}") for i in range(139)]
    sampled = {r.name for r in gating._spread_sample(repos, gating.SAMPLE_SIZE)}
    fuzzed = [r.name for r in repos if r.name not in sampled][:8]
    analyses = {name: {"fuzz"} for name in fuzzed}

    without = await _gate(GateClient(analyses=analyses), repos)
    assert not without[SignalType.FUZZ].supported

    client = GateClient(
        analyses=analyses, publishers={FUZZ_PUBLISHER: NOW - dt.timedelta(hours=6)}
    )
    with_run = await _gate(client, repos)
    assert with_run[SignalType.FUZZ].supported


async def test_stale_publisher_run_falls_through_to_the_sample() -> None:
    client = GateClient(
        analyses={"b": {"fuzz"}},
        publishers={FUZZ_PUBLISHER: NOW - dt.timedelta(days=8)},
    )
    results = await _gate(client, [_repo("a"), _repo("b")])
    assert results[SignalType.FUZZ].evidence == "analyses on b"
    assert "fuzz" in client.probed_tools()


async def test_no_publisher_run_without_sample_evidence_skips() -> None:
    # A probe answering no evidence (a non-200, a malformed body, no runs)
    # leaves the decision to the sample, which finds nothing here.
    client = GateClient()
    results = await _gate(client, [_repo("a")])
    assert not results[SignalType.FUZZ].supported
    assert ("a", "fuzz") in client.tool_probes


async def test_alert_and_ruleset_evidence_decide_before_publishers() -> None:
    client = GateClient()
    await _gate(
        client, [_repo("a")], alerts=[_cs_alert("fuzz")], rulesets=[_zizmor_ruleset()]
    )
    probed = {workflow for _, workflow, _ in client.publisher_probes}
    assert probed == {"aislop-sarif-publish.yaml"}


async def test_empty_publisher_entry_makes_no_probe() -> None:
    client = GateClient()
    await _gate(
        client, [_repo("a")], publishers={**DEFAULT_PUBLISHER_WORKFLOWS, "fuzz": ""}
    )
    probed = {workflow for _, workflow, _ in client.publisher_probes}
    assert probed == {"zizmor-sarif-publish.yaml", "aislop-sarif-publish.yaml"}


async def test_scorecard_never_gets_a_publisher_probe() -> None:
    client = GateClient(publishers={".github:scorecard.yaml": NOW})
    results = await _gate(
        client, [_repo("a")], publishers={"scorecard": ".github:scorecard.yaml"}
    )
    assert client.publisher_probes == []
    assert not results[SignalType.SCORECARD].supported
