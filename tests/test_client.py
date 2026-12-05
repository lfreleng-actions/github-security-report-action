# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Transport tests for the async GitHub client (no live network: respx)."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import socket
from collections.abc import AsyncIterator, Callable, Coroutine, Sequence
from typing import Any

import httpx
import pytest
import respx

from github_security_report.authors import MembershipGap
from github_security_report.client import (
    API_MAX_RETRIES,
    AuthError,
    GitHubClient,
    GraphBatchError,
    NetworkError,
    _endpoint_diagnostics,
    _https_endpoint,
    _parse_retry_after,
    queries,
)
from github_security_report.client import transport as transport_mod
from github_security_report.secret_patterns import (
    EXPLICIT_SECRET_TYPES,
    GENERIC_SECRET_TYPES,
    SECRET_TYPE_FILTER,
)

API = "https://api.github.com"
SCORECARD = "https://api.securityscorecards.dev"


@pytest.fixture
async def client() -> AsyncIterator[GitHubClient]:
    c = GitHubClient("test-token", concurrency=4)
    yield c
    await c.aclose()


async def _no_sleep(delay: float) -> None:
    """Stand-in for ``asyncio.sleep`` so retry backoff costs a test no time."""


@respx.mock
async def test_list_org_repos_skips_disabled_and_empty(client: GitHubClient) -> None:
    respx.get(f"{API}/orgs/o/repos").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"name": "live", "full_name": "o/live", "html_url": "u", "size": 10},
                {"name": "empty", "full_name": "o/empty", "html_url": "u", "size": 0},
                {
                    "name": "dead",
                    "full_name": "o/dead",
                    "html_url": "u",
                    "size": 5,
                    "disabled": True,
                },
            ],
        )
    )
    status, repos = await client.list_org_repos("o")
    assert status == 200
    assert [r.name for r in repos] == ["live"]


@respx.mock
async def test_list_org_repos_reads_feature_states_when_listed(
    client: GitHubClient,
) -> None:
    # GitHub includes security_and_analysis for a token with admin or
    # security-manager rights. Its two states spare a probe each per repo;
    # a repository listed without the block, or with an unexpected status,
    # leaves them None so the probes still run.
    respx.get(f"{API}/orgs/o/repos").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "name": "told",
                    "full_name": "o/told",
                    "html_url": "u",
                    "size": 1,
                    "security_and_analysis": {
                        "secret_scanning": {"status": "enabled"},
                        "dependabot_security_updates": {"status": "disabled"},
                        "dependabot_malware_alerts": {"status": "enabled"},
                    },
                },
                {"name": "mute", "full_name": "o/mute", "html_url": "u", "size": 1},
                {
                    "name": "odd",
                    "full_name": "o/odd",
                    "html_url": "u",
                    "size": 1,
                    "security_and_analysis": {"secret_scanning": {"status": "???"}},
                },
            ],
        )
    )
    _status, repos = await client.list_org_repos("o")
    by_name = {r.name: r for r in repos}
    assert (by_name["told"].secret_scanning, by_name["told"].security_updates) == (
        True,
        False,
    )
    assert (by_name["mute"].secret_scanning, by_name["mute"].security_updates) == (
        None,
        None,
    )
    assert by_name["odd"].secret_scanning is None
    # The malware alerts key is absent from GitHub's schema today; parsed
    # when present, None when not.
    assert by_name["told"].malware_alerts is True
    assert by_name["mute"].malware_alerts is None
    assert by_name["odd"].malware_alerts is None


@respx.mock
async def test_list_org_repos_keeps_each_default_branch(client: GitHubClient) -> None:
    # Every per-branch read follows Repo.default_branch, so a repository on
    # "master" must not silently become "main" and query the wrong ref.
    respx.get(f"{API}/orgs/o/repos").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "name": "old",
                    "full_name": "o/old",
                    "html_url": "u",
                    "size": 10,
                    "default_branch": "master",
                },
                {"name": "bare", "full_name": "o/bare", "html_url": "u", "size": 10},
            ],
        )
    )
    _status, repos = await client.list_org_repos("o")
    assert {r.name: r.default_branch for r in repos} == {
        "old": "master",
        "bare": "main",
    }


@respx.mock
async def test_list_org_repos_carries_the_accounts_admin_right(
    client: GitHubClient,
) -> None:
    def entry(name: str) -> dict:
        return {"name": name, "full_name": f"o/{name}", "html_url": "u", "size": 1}

    respx.get(f"{API}/orgs/o/repos").mock(
        return_value=httpx.Response(
            200,
            json=[
                {**entry("own"), "permissions": {"admin": True, "push": True}},
                {**entry("member"), "permissions": {"admin": False, "push": True}},
                entry("bare"),
            ],
        )
    )
    _status, repos = await client.list_org_repos("o")
    assert {r.name: r.admin for r in repos} == {
        "own": True,
        "member": False,
        "bare": None,
    }


@respx.mock
async def test_list_org_repos_reports_incomplete_status(client: GitHubClient) -> None:
    # A first page that succeeds followed by a failing page must surface the
    # failing status so the caller can flag the report as partial.
    page1 = httpx.Response(
        200,
        json=[{"name": "r1", "full_name": "o/r1", "html_url": "u", "size": 10}],
        headers={"Link": f'<{API}/orgs/o/repos?page=2>; rel="next"'},
    )
    page2 = httpx.Response(403)
    route = respx.get(url__startswith=f"{API}/orgs/o/repos")
    route.side_effect = [page1, page2]
    status, repos = await client.list_org_repos("o")
    assert status == 403
    assert [r.name for r in repos] == ["r1"]


@respx.mock
async def test_org_bulk_alerts_paginates(client: GitHubClient) -> None:
    page1 = httpx.Response(
        200,
        json=[{"number": 1}],
        headers={"Link": f'<{API}/orgs/o/code-scanning/alerts?page=2>; rel="next"'},
    )
    page2 = httpx.Response(200, json=[{"number": 2}])
    route = respx.get(url__startswith=f"{API}/orgs/o/code-scanning/alerts")
    route.side_effect = [page1, page2]
    status, alerts = await client.org_bulk_alerts("o", "code-scanning")
    assert status == 200
    assert [a["number"] for a in alerts] == [1, 2]


@respx.mock
async def test_org_bulk_alerts_reports_error_status(client: GitHubClient) -> None:
    # A forbidden sweep must surface its status so callers can degrade affected
    # signals to unknown rather than treating the empty result as clean.
    respx.get(url__startswith=f"{API}/orgs/o/dependabot/alerts").mock(
        return_value=httpx.Response(403)
    )
    status, alerts = await client.org_bulk_alerts("o", "dependabot")
    assert status == 403
    assert alerts == []


@respx.mock
async def test_get_list_later_page_failure_returns_partial_and_status(
    client: GitHubClient,
) -> None:
    # A first page that succeeds followed by a failing page must return the
    # partial items WITH the failing status, so callers know the data is
    # incomplete and do not report a falsely-clean undercount.
    page1 = httpx.Response(
        200,
        json=[{"number": 1}],
        headers={"Link": f'<{API}/orgs/o/dependabot/alerts?page=2>; rel="next"'},
    )
    page2 = httpx.Response(403)
    route = respx.get(url__startswith=f"{API}/orgs/o/dependabot/alerts")
    route.side_effect = [page1, page2]
    status, alerts = await client.org_bulk_alerts("o", "dependabot")
    assert status == 403
    assert [a["number"] for a in alerts] == [1]


@respx.mock
async def test_paginate_stop_predicate_ends_walk_on_first_match(
    client: GitHubClient,
) -> None:
    # The first item the predicate accepts, and everything after it, is
    # dropped, and no further page is requested: an incremental read of a
    # newest-first list costs one page once it meets data it already holds.
    page1 = httpx.Response(
        200,
        json={"total_count": 5, "workflow_runs": [{"n": 5}, {"n": 4}, {"n": 3}]},
        headers={
            "Link": f'<{API}/repos/o/r/actions/runs?page=2>; rel="next"',
            "ETag": 'W/"abc"',
        },
    )
    route = respx.get(url__startswith=f"{API}/repos/o/r/actions/runs")
    route.side_effect = [page1, httpx.Response(500)]
    result = await client._paginate(
        f"{API}/repos/o/r/actions/runs",
        items_key="workflow_runs",
        stop=lambda item: item["n"] <= 3,
    )
    assert result.status == 200
    assert [item["n"] for item in result.items] == [5, 4]
    assert result.stopped is True
    assert result.etag == 'W/"abc"'
    assert route.call_count == 1


@respx.mock
async def test_paginate_presents_etag_and_reads_304_as_unchanged(
    client: GitHubClient,
) -> None:
    route = respx.get(f"{API}/repos/o/r/actions/runs").mock(
        return_value=httpx.Response(304)
    )
    result = await client._paginate(
        f"{API}/repos/o/r/actions/runs", items_key="workflow_runs", etag='W/"abc"'
    )
    assert result.status == 304
    assert result.items == []
    assert result.stopped is False
    assert route.calls.last.request.headers["If-None-Match"] == 'W/"abc"'


@respx.mock
async def test_paginate_walks_every_page_without_a_stop(
    client: GitHubClient,
) -> None:
    # Without a predicate the walk reaches the last page; an enveloped page
    # that lacks the items key reads as empty rather than failing the walk.
    page1 = httpx.Response(
        200,
        json={"workflow_runs": [{"n": 2}]},
        headers={"Link": f'<{API}/repos/o/r/actions/runs?page=2>; rel="next"'},
    )
    page2 = httpx.Response(
        200,
        json={"total_count": 0},
        headers={"Link": f'<{API}/repos/o/r/actions/runs?page=3>; rel="next"'},
    )
    page3 = httpx.Response(200, json={"workflow_runs": [{"n": 1}]})
    route = respx.get(url__startswith=f"{API}/repos/o/r/actions/runs")
    route.side_effect = [page1, page2, page3]
    result = await client._paginate(
        f"{API}/repos/o/r/actions/runs", items_key="workflow_runs"
    )
    assert result.status == 200
    assert [item["n"] for item in result.items] == [2, 1]
    assert result.stopped is False
    assert route.call_count == 3


def _tool_analysis(tool: str, **extra: object) -> dict:
    """A code-scanning analysis entry uploaded by ``tool``."""
    return {"tool": {"name": tool}, "created_at": "2026-10-01T00:00:00Z", **extra}


@respx.mock
async def test_code_scanning_tools_reads_one_unfiltered_page(
    client: GitHubClient,
) -> None:
    # A history that fits one page answers every tool from that page alone:
    # CodeQL and Scorecard are named, zizmor and aislop are absent, and no
    # per-tool probe is spent.
    route = respx.get(url__startswith=f"{API}/repos/o/r/code-scanning/analyses").mock(
        return_value=httpx.Response(
            200, json=[_tool_analysis("CodeQL"), _tool_analysis("Scorecard")]
        )
    )
    status, tools = await client.code_scanning_tools("o", "r")
    assert status == 200
    assert tools == {"CodeQL", "Scorecard"}
    assert route.call_count == 1
    params = route.calls.last.request.url.params
    assert params["per_page"] == "100" and "tool_name" not in params


@respx.mock
async def test_code_scanning_tools_probes_tools_a_full_page_omits(
    client: GitHubClient,
) -> None:
    # A full page may hide an older, low-frequency tool beneath the busy
    # ones, so each tool it does not name is probed with the tool_name
    # filter -- and only those, so a page naming a tool never re-asks for it.
    def _side(request: httpx.Request) -> httpx.Response:
        tool = request.url.params.get("tool_name")
        if tool is None:
            return httpx.Response(200, json=[_tool_analysis("CodeQL")] * 100)
        return httpx.Response(
            200, json=[_tool_analysis(tool)] if tool == "zizmor" else []
        )

    route = respx.get(url__startswith=f"{API}/repos/o/r/code-scanning/analyses").mock(
        side_effect=_side
    )
    status, tools = await client.code_scanning_tools("o", "r")
    assert status == 200
    assert tools == {"CodeQL", "zizmor"}
    probed = sorted(
        c.request.url.params["tool_name"]
        for c in route.calls
        if "tool_name" in c.request.url.params
    )
    assert probed == ["Scorecard", "aislop", "fuzz", "zizmor"]


@respx.mock
async def test_code_scanning_page_is_read_once_per_repository(
    client: GitHubClient,
) -> None:
    # Gating, the enablement probes and the CodeQL walk all consult the same
    # page, and concurrent askers share one request.
    route = respx.get(url__startswith=f"{API}/repos/o/r/code-scanning/analyses").mock(
        return_value=httpx.Response(200, json=[_tool_analysis("zizmor")])
    )
    present, (status, tools), again = await asyncio.gather(
        client.code_scanning_tool_present("o", "r", "zizmor"),
        client.code_scanning_tools("o", "r"),
        client.code_scanning_tool_present("o", "r", "CodeQL"),
    )
    assert (present, status, tools, again) == (True, 200, {"zizmor"}, False)
    assert route.call_count == 1


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (
            httpx.Response(
                200, json={"workflow_runs": [{"created_at": "2026-11-27T12:00:00Z"}]}
            ),
            True,
        ),
        (
            httpx.Response(
                200, json={"workflow_runs": [{"created_at": "2026-11-27T11:59:59Z"}]}
            ),
            False,
        ),
        (
            httpx.Response(
                200, json={"workflow_runs": [{"created_at": "2026-12-01T00:00:00"}]}
            ),
            False,
        ),
        (httpx.Response(200, json={"total_count": 1, "workflow_runs": [{}]}), False),
        (httpx.Response(200, json={"total_count": 0, "workflow_runs": []}), False),
        (httpx.Response(404, json={"message": "Not Found"}), False),
        (httpx.Response(200, json=[{"id": 1}]), False),
        (httpx.Response(200, json={"workflow_runs": {"id": 1}}), False),
        (httpx.Response(200, content=b"<html>proxy</html>"), False),
    ],
    ids=[
        "run",
        "same-day-before-cutoff",
        "naive-created-at",
        "no-created-at",
        "empty",
        "404",
        "list-body",
        "runs-not-list",
        "not-json",
    ],
)
@respx.mock
async def test_publisher_recent_success(
    client: GitHubClient, response: httpx.Response, expected: bool
) -> None:
    route = respx.get(
        f"{API}/repos/o/.github/actions/workflows/fuzz-sarif-publish.yaml/runs"
    ).mock(return_value=response)
    since = dt.datetime(2026, 11, 27, 12, tzinfo=dt.UTC)
    found = await client.publisher_recent_success(
        "o", ".github", "fuzz-sarif-publish.yaml", since
    )
    assert found is expected
    params = route.calls.last.request.url.params
    assert params["status"] == "success"
    assert params["per_page"] == "1"
    assert params["created"] == ">=2026-11-27T12:00:00Z"


@respx.mock
async def test_publisher_file_name_is_one_encoded_segment(
    client: GitHubClient,
) -> None:
    route = respx.get(
        f"{API}/repos/o/.github/actions/workflows/fuzz%20nightly%23a%3Fb.yaml/runs"
    ).mock(
        return_value=httpx.Response(
            200, json={"workflow_runs": [{"created_at": "2026-12-01T00:00:00Z"}]}
        )
    )
    since = dt.datetime(2026, 11, 27, 12, tzinfo=dt.UTC)
    found = await client.publisher_recent_success(
        "o", ".github", "fuzz nightly#a?b.yaml", since
    )
    assert found is True
    assert route.called


@respx.mock
async def test_publisher_unreachable_is_no_evidence(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ``_request`` raises NetworkError once its retries are spent; a probe
    # that only adds evidence must not abort the organisation report.
    async def _no_sleep(delay: float) -> None:
        return None

    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _no_sleep
    )
    respx.get(
        f"{API}/repos/o/.github/actions/workflows/fuzz-sarif-publish.yaml/runs"
    ).mock(side_effect=httpx.ConnectError("boom"))
    since = dt.datetime(2026, 11, 27, 12, tzinfo=dt.UTC)
    found = await client.publisher_recent_success(
        "o", ".github", "fuzz-sarif-publish.yaml", since
    )
    assert found is False


@respx.mock
async def test_publisher_rejected_credentials_still_abort(
    client: GitHubClient,
) -> None:
    respx.get(
        f"{API}/repos/o/.github/actions/workflows/fuzz-sarif-publish.yaml/runs"
    ).mock(return_value=httpx.Response(401, json={"message": "Bad credentials"}))
    since = dt.datetime(2026, 11, 27, 12, tzinfo=dt.UTC)
    with pytest.raises(AuthError):
        await client.publisher_recent_success(
            "o", ".github", "fuzz-sarif-publish.yaml", since
        )


@respx.mock
async def test_code_scanning_disabled_returns_404(client: GitHubClient) -> None:
    respx.get(f"{API}/repos/o/r/code-scanning/analyses").mock(
        return_value=httpx.Response(404, json={"message": "no analysis found"})
    )
    status, tools = await client.code_scanning_tools("o", "r")
    assert status == 404
    assert tools == set()


@respx.mock
async def test_secret_scanning_status(client: GitHubClient) -> None:
    respx.get(f"{API}/repos/o/r/secret-scanning/alerts").mock(
        return_value=httpx.Response(404)
    )
    assert await client.secret_scanning_status("o", "r") == 404


# --------------------------------------------------------------------------- #
# Secret scanning: the two-pass sweep over GitHub's three pattern categories
# --------------------------------------------------------------------------- #
PATTERN_CONFIGS = f"{API}/orgs/o/secret-scanning/pattern-configurations"

_GENERIC_ALERT = {
    "number": 2,
    "url": f"{API}/repos/o/r/secret-scanning/alerts/2",
    "secret_type": "generic_private_key",
    "repository": {"name": "r", "full_name": "o/r"},
}
_PASSWORD_ALERT = {
    "number": 4,
    "url": f"{API}/repos/o/r/secret-scanning/alerts/4",
    "secret_type": "password",
    "repository": {"name": "r", "full_name": "o/r"},
}
_DEFAULT_ALERT = {
    "number": 1,
    "url": f"{API}/repos/o/r/secret-scanning/alerts/1",
    "secret_type": "github_personal_access_token",
    "repository": {"name": "r", "full_name": "o/r"},
}


def _mock_pattern_configs(status: int = 404, json: object = None) -> None:
    """Mock the best-effort pattern inventory read every sweep issues first."""
    respx.get(url__startswith=PATTERN_CONFIGS).mock(
        return_value=httpx.Response(status, json=json)
    )


def _secret_type_of(request: httpx.Request) -> str | None:
    """The ``secret_type`` filter one sweep request carried, if any."""
    value = httpx.QueryParams(request.url.query).get("secret_type")
    return str(value) if value is not None else None


def _split_sweep(
    default: httpx.Response, explicit: httpx.Response
) -> Callable[[httpx.Request], httpx.Response]:
    """Answer the unfiltered and secret_type-filtered halves differently.

    Keyed on the request itself rather than on call order, because the two
    halves are issued concurrently.
    """

    def _side(request: httpx.Request) -> httpx.Response:
        return default if _secret_type_of(request) is None else explicit

    return _side


@respx.mock
async def test_secret_scanning_sweep_requests_omitted_patterns(
    client: GitHubClient,
) -> None:
    # The regression guard for issue #146: GitHub's default alert listing
    # excludes the generic and AI-detected patterns, and answers 200 [] rather
    # than an error, so a sweep that drops this filter reports a leaking org as
    # clean. Assert the filter reaches the wire, naming every omitted pattern.
    _mock_pattern_configs()
    route = respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts")
    route.side_effect = _split_sweep(
        httpx.Response(200, json=[]),
        httpx.Response(200, json=[_GENERIC_ALERT, _PASSWORD_ALERT]),
    )
    status, alerts = await client.org_bulk_alerts("o", "secret-scanning")
    assert status == 200
    # The org would otherwise have been reported as clean.
    assert [a["number"] for a in alerts] == [2, 4]
    filters = {_secret_type_of(call.request) for call in route.calls}
    assert filters == {None, SECRET_TYPE_FILTER}
    sent = set(SECRET_TYPE_FILTER.split(","))
    assert sent == set(EXPLICIT_SECRET_TYPES)
    # Both omitted categories must be named; covering only one leaves the other
    # reading as clean, which is the bug in a narrower form.
    assert sent >= set(GENERIC_SECRET_TYPES) and "password" in sent


@respx.mock
async def test_secret_scanning_sweep_merges_both_passes(
    client: GitHubClient,
) -> None:
    # Adding the generic pass must not cost the default patterns their alerts.
    _mock_pattern_configs()
    respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts").mock(
        side_effect=_split_sweep(
            httpx.Response(200, json=[_DEFAULT_ALERT]),
            httpx.Response(200, json=[_GENERIC_ALERT]),
        )
    )
    status, alerts = await client.org_bulk_alerts("o", "secret-scanning")
    assert status == 200
    assert [a["number"] for a in alerts] == [1, 2]


@respx.mock
async def test_secret_scanning_sweep_deduplicates_overlap(
    client: GitHubClient,
) -> None:
    # Should GitHub ever return one alert from both halves, it must be counted
    # once: a doubled count would misreport an offender's severity.
    _mock_pattern_configs()
    respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts").mock(
        side_effect=_split_sweep(
            httpx.Response(200, json=[_GENERIC_ALERT]),
            httpx.Response(200, json=[_GENERIC_ALERT]),
        )
    )
    _status, alerts = await client.org_bulk_alerts("o", "secret-scanning")
    assert [a["number"] for a in alerts] == [2]


@respx.mock
@pytest.mark.parametrize("failing", ["default", "named"])
async def test_secret_scanning_half_failure_degrades_the_sweep(
    client: GitHubClient, failing: str, caplog: pytest.LogCaptureFixture
) -> None:
    # Half a sweep is not an authoritative "clean": whichever pass fails, the
    # status must be non-200 so the signal degrades to unknown rather than
    # reporting the successful pass's answer as the whole truth.
    _mock_pattern_configs()
    ok = httpx.Response(200, json=[])
    forbidden = httpx.Response(403)
    respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts").mock(
        side_effect=_split_sweep(
            forbidden if failing == "default" else ok,
            ok if failing == "default" else forbidden,
        )
    )
    with caplog.at_level(logging.WARNING):
        status, _alerts = await client.org_bulk_alerts("o", "secret-scanning")
    assert status == 403
    assert "completed only one of its two passes" in caplog.text


@respx.mock
async def test_secret_scanning_total_failure_is_not_partial_coverage(
    client: GitHubClient, caplog: pytest.LogCaptureFixture
) -> None:
    # Two passes failing with *different* statuses completed no pass at all.
    # Reporting that as partial coverage would misdirect whoever reads the
    # log; the caller already reports a wholly unreadable sweep.
    _mock_pattern_configs()
    respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts").mock(
        side_effect=_split_sweep(httpx.Response(403), httpx.Response(500))
    )
    with caplog.at_level(logging.WARNING):
        status, _alerts = await client.org_bulk_alerts("o", "secret-scanning")
    assert status == 403
    assert "completed only one of its two passes" not in caplog.text


@respx.mock
async def test_secret_scanning_half_failure_keeps_the_alerts_it_read(
    client: GitHubClient,
) -> None:
    # Positive evidence of a leaked secret is actionable even when the other
    # half of the sweep failed, so the alerts travel with the failing status.
    _mock_pattern_configs()
    respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts").mock(
        side_effect=_split_sweep(
            httpx.Response(500),
            httpx.Response(200, json=[_GENERIC_ALERT]),
        )
    )
    status, alerts = await client.org_bulk_alerts("o", "secret-scanning")
    assert status == 500
    assert [a["number"] for a in alerts] == [2]


@respx.mock
async def test_repo_secret_scanning_counts_omitted_patterns(
    client: GitHubClient,
) -> None:
    # The per-repo path (repo-scope runs) needs the same two-pass read; without
    # it, sigul-sign-docker's two private keys read as a clean repository.
    _mock_pattern_configs()
    route = respx.get(url__startswith=f"{API}/repos/o/r/secret-scanning/alerts")
    route.side_effect = _split_sweep(
        httpx.Response(200, json=[]),
        httpx.Response(
            200,
            json=[
                _GENERIC_ALERT,
                {
                    **_GENERIC_ALERT,
                    "number": 3,
                    "url": f"{API}/repos/o/r/secret-scanning/alerts/3",
                },
            ],
        ),
    )
    enabled_status, read_status, open_count = await client.repo_secret_scanning(
        "o", "r"
    )
    assert (enabled_status, read_status, open_count) == (200, 200, 2)
    assert {_secret_type_of(call.request) for call in route.calls} == {
        None,
        SECRET_TYPE_FILTER,
    }


@respx.mock
@pytest.mark.parametrize("forbidden_half", ["default", "explicit"])
async def test_repo_secret_scanning_separates_its_two_statuses(
    client: GitHubClient, forbidden_half: str
) -> None:
    # Repo scope has no independent enablement probe, so one status used to do
    # both jobs. A 200 from either half proves the endpoint is readable and the
    # feature on, so enablement stays 200 while the read status degrades --
    # otherwise a forbidden half would classify a repository with two known
    # private keys as "insufficient permission" instead of as an offender.
    _mock_pattern_configs()
    with_alerts = httpx.Response(200, json=[_GENERIC_ALERT])
    forbidden = httpx.Response(403)
    respx.get(url__startswith=f"{API}/repos/o/r/secret-scanning/alerts").mock(
        side_effect=_split_sweep(
            forbidden if forbidden_half == "default" else with_alerts,
            with_alerts if forbidden_half == "default" else forbidden,
        )
    )
    enabled_status, read_status, open_count = await client.repo_secret_scanning(
        "o", "r"
    )
    assert enabled_status == 200
    assert read_status == 403
    assert open_count == 1


@respx.mock
async def test_repo_secret_scanning_paginated_failure_keeps_enablement(
    client: GitHubClient,
) -> None:
    # Both halves can end on a failing status and still be holding alerts: a
    # page that fails mid-pagination returns what it already collected. An
    # alert can only have come out of a 200 body, so it proves the endpoint was
    # enabled and readable -- without that, a 403 on page two would classify a
    # repository whose page one listed a leaked private key as "insufficient
    # permission" rather than as an offender.
    _mock_pattern_configs()

    def _paginated(request: httpx.Request) -> httpx.Response:
        if "page=2" in str(request.url):
            return httpx.Response(403)
        return httpx.Response(
            200,
            json=[_GENERIC_ALERT],
            headers={
                "Link": (f'<{API}/repos/o/r/secret-scanning/alerts?page=2>; rel="next"')
            },
        )

    respx.get(url__startswith=f"{API}/repos/o/r/secret-scanning/alerts").mock(
        side_effect=_paginated
    )
    enabled_status, read_status, open_count = await client.repo_secret_scanning(
        "o", "r"
    )
    assert enabled_status == 200  # an alert in hand proves the endpoint answered
    assert read_status == 403  # ...but the list is still incomplete
    assert open_count == 1


@respx.mock
async def test_repo_secret_scanning_disabled_reports_404_enablement(
    client: GitHubClient,
) -> None:
    # Both halves 404: the feature really is off, and must still nag rather
    # than be softened into an unknown by the new two-status split.
    _mock_pattern_configs()
    respx.get(url__startswith=f"{API}/repos/o/r/secret-scanning/alerts").mock(
        return_value=httpx.Response(404)
    )
    assert await client.repo_secret_scanning("o", "r") == (404, 404, 0)


@respx.mock
async def test_unknown_generic_pattern_slug_warns(
    client: GitHubClient, caplog: pytest.LogCaptureFixture
) -> None:
    # A slug GitHub no longer recognises is answered with 200 [], which is
    # indistinguishable from clean, so the rot has to be reported out of band.
    kept = [s for s in GENERIC_SECRET_TYPES if s != "rsa_private_key"]
    _mock_pattern_configs(
        200, {"provider_pattern_overrides": [{"slug": slug} for slug in kept]}
    )
    respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts").mock(
        return_value=httpx.Response(200, json=[])
    )
    with caplog.at_level(logging.WARNING):
        await client.org_bulk_alerts("o", "secret-scanning")
    assert "rsa_private_key" in caplog.text


@respx.mock
async def test_unreadable_pattern_inventory_stays_quiet(
    client: GitHubClient, caplog: pytest.LogCaptureFixture
) -> None:
    # The inventory endpoint needs an org permission the tool does not ask for,
    # and the owner may be a user account, so 404 is the ordinary answer for a
    # correctly-configured run and must not nag. The sweep still happens.
    _mock_pattern_configs(404)
    route = respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts")
    route.mock(return_value=httpx.Response(200, json=[]))
    with caplog.at_level(logging.WARNING):
        status, _alerts = await client.org_bulk_alerts("o", "secret-scanning")
    assert status == 200
    assert len(route.calls) == 2
    assert caplog.text == ""


@respx.mock
@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(httpx.ConnectError("boom"), id="transport-failure"),
        pytest.param(httpx.Response(503), id="retryable-server-error"),
        pytest.param(httpx.Response(429), id="rate-limited"),
    ],
)
async def test_unreadable_pattern_inventory_never_warns_or_aborts(
    client: GitHubClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    failure: httpx.Response | Exception,
) -> None:
    # Being best-effort has to include the transport *and* its retry chatter.
    # ``_request`` raises NetworkError once the retry budget is spent, so
    # without a guard a timeout here would abort the run before a single alert
    # was read; and it logs each retry at WARNING, so an optional probe would
    # otherwise fill a healthy run's output with warnings about a signal
    # nothing depends on. Both retryable statuses are covered because they take
    # different paths through the retry planner (server error vs rate limit).
    async def _no_sleep(delay: float) -> None:
        return None

    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _no_sleep
    )
    route = respx.get(url__startswith=PATTERN_CONFIGS)
    if isinstance(failure, httpx.Response):
        route.mock(return_value=failure)
    else:
        route.mock(side_effect=failure)
    respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts").mock(
        side_effect=_split_sweep(
            httpx.Response(200, json=[]),
            httpx.Response(200, json=[_GENERIC_ALERT]),
        )
    )
    with caplog.at_level(logging.WARNING):
        status, alerts = await client.org_bulk_alerts("o", "secret-scanning")
    assert status == 200
    assert [a["number"] for a in alerts] == [2]
    assert caplog.text == ""  # not a single retry warning from the optional read


@respx.mock
async def test_malformed_pattern_inventory_does_not_abort_the_sweep(
    client: GitHubClient, caplog: pytest.LogCaptureFixture
) -> None:
    # A 200 carrying something other than JSON -- a proxy error page, a
    # truncated body -- tells us nothing about the pattern list. Letting
    # resp.json() raise would fail a security report over an optional check,
    # and would leak the pooled connection on the way out.
    respx.get(url__startswith=PATTERN_CONFIGS).mock(
        return_value=httpx.Response(
            200, content=b"<html>502 Bad Gateway</html>", headers={}
        )
    )
    respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts").mock(
        side_effect=_split_sweep(
            httpx.Response(200, json=[]),
            httpx.Response(200, json=[_GENERIC_ALERT]),
        )
    )
    with caplog.at_level(logging.WARNING):
        status, alerts = await client.org_bulk_alerts("o", "secret-scanning")
    assert status == 200
    assert [a["number"] for a in alerts] == [2]
    assert caplog.text == ""  # unverifiable, not a reportable fault


@respx.mock
async def test_rejected_credentials_on_pattern_inventory_still_abort(
    client: GitHubClient,
) -> None:
    # The one failure the optional check must NOT swallow. AuthError subclasses
    # NetworkError, so a bare "except NetworkError" here would turn rejected
    # credentials into a shrug and let the run render every repository as clean
    # out of nothing but 401s.
    respx.get(url__startswith=PATTERN_CONFIGS).mock(
        return_value=httpx.Response(401, json={"message": "Bad credentials"})
    )
    # Deliberately unrealistic -- a rejected token would fail this read too --
    # so that the inventory read is the only thing that can raise, and swallowing
    # its 401 fails as a plain "DID NOT RAISE" rather than as a knock-on error.
    respx.get(url__startswith=f"{API}/orgs/o/secret-scanning/alerts").mock(
        return_value=httpx.Response(200, json=[])
    )
    with pytest.raises(AuthError):
        await client.org_bulk_alerts("o", "secret-scanning")


@respx.mock
async def test_dependabot_enabled_true_false_and_indeterminate(
    client: GitHubClient,
) -> None:
    route = respx.post(f"{API}/graphql")
    route.side_effect = [
        httpx.Response(
            200, json={"data": {"repository": {"hasVulnerabilityAlertsEnabled": True}}}
        ),
        httpx.Response(
            200, json={"data": {"repository": {"hasVulnerabilityAlertsEnabled": False}}}
        ),
        httpx.Response(200, json={"data": {"repository": None}}),
    ]
    assert await client.dependabot_enabled("o", "r") is True
    assert await client.dependabot_enabled("o", "r") is False
    assert await client.dependabot_enabled("o", "r") is None


@respx.mock
async def test_scorecard_score(client: GitHubClient) -> None:
    respx.get(f"{SCORECARD}/projects/github.com/o/good").mock(
        return_value=httpx.Response(200, json={"score": 8.2})
    )
    respx.get(f"{SCORECARD}/projects/github.com/o/none").mock(
        return_value=httpx.Response(404)
    )
    assert await client.scorecard_score("o", "good") == (200, 8.2)
    assert await client.scorecard_score("o", "none") == (404, None)


@respx.mock
async def test_backoff_retries_then_succeeds(
    client: GitHubClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    slept: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        slept.append(delay)

    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _fake_sleep
    )
    route = respx.get(f"{API}/repos/o/r/secret-scanning/alerts")
    route.side_effect = [
        httpx.Response(429, headers={"retry-after": "1"}),
        httpx.Response(200, json=[]),
    ]
    with caplog.at_level(logging.WARNING):
        status = await client.secret_scanning_status("o", "r")
    assert status == 200
    assert slept == [1.0]
    # An ordinary read still warns on retry: _request's ``quiet`` mode exists
    # for optional probes only, and must not become the default. Losing this
    # would hide rate limiting and server errors from whoever runs the report.
    assert "rate limited on" in caplog.text


@respx.mock
async def test_429_without_headers_is_retried(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A 429 carries no Retry-After and no x-ratelimit-remaining header. It still
    # means "Too Many Requests", so the client must back off on the shared
    # schedule rather than returning the un-retried 429.
    slept: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        slept.append(delay)

    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _fake_sleep
    )
    route = respx.get(f"{API}/repos/o/r/secret-scanning/alerts")
    route.side_effect = [
        httpx.Response(429),
        httpx.Response(200, json=[]),
    ]
    status = await client.secret_scanning_status("o", "r")
    assert status == 200
    # Backed off once on the default schedule (no Retry-After to honour).
    assert len(slept) == 1 and slept[0] > 0.0


@respx.mock
async def test_403_with_malformed_retry_after_is_retried(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A 403 carrying a Retry-After header is secondary rate limiting even when
    # the value is unparsable. Its mere presence must trigger a backoff on the
    # exponential schedule rather than being mistaken for a permission error.
    slept: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        slept.append(delay)

    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _fake_sleep
    )
    route = respx.get(f"{API}/repos/o/r/secret-scanning/alerts")
    route.side_effect = [
        httpx.Response(403, headers={"retry-after": "not-a-number"}),
        httpx.Response(200, json=[]),
    ]
    status = await client.secret_scanning_status("o", "r")
    assert status == 200
    assert len(slept) == 1 and slept[0] > 0.0


@respx.mock
async def test_genuine_403_not_retried(client: GitHubClient) -> None:
    # A 403 with rate-limit budget remaining is a real permission error.
    respx.get(f"{API}/repos/o/r/code-scanning/analyses").mock(
        return_value=httpx.Response(403, headers={"x-ratelimit-remaining": "4999"})
    )
    status, tools = await client.code_scanning_tools("o", "r")
    assert status == 403


@respx.mock
async def test_github_transport_failure_raises_network_error(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A transport failure (DNS/TLS/connect/read) to the GitHub API that
    # survives every retry must hard-fail with NetworkError rather than
    # fabricating a degraded result: a report built without live data is
    # actively misleading (e.g. empty tables rendered as "all clean").
    slept: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        slept.append(delay)

    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _fake_sleep
    )
    route = respx.get(f"{API}/repos/o/r/secret-scanning/alerts")
    route.mock(side_effect=httpx.ConnectError("boom"))

    with pytest.raises(NetworkError) as excinfo:
        await client.secret_scanning_status("o", "r")

    # The initial attempt plus API_MAX_RETRIES retries were made, with
    # exponential backoff (1s, 2s, 4s) between them.
    assert route.call_count == API_MAX_RETRIES + 1
    assert slept == [1.0, 2.0, 4.0]
    # The message carries the friendly line plus a dedicated host/port line.
    msg = str(excinfo.value)
    assert "GitHub API is unreachable" in msg
    assert "host=api.github.com" in msg
    assert "port=443" in msg


async def test_endpoint_diagnostics_reports_resolved_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The diagnostics line carries the host, the resolved IP(s) and the port so
    # an operator can tell a DNS failure from a host that resolves but will not
    # connect. The resolver runs through the event loop (not blocking
    # socket.getaddrinfo); patch the bounded wait_for to return a fixed answer.
    async def _fake_wait_for(
        awaitable: Coroutine[Any, Any, Any], timeout: float
    ) -> object:
        awaitable.close()  # the real wait_for awaits it; close to avoid a warning
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("140.82.112.3", 443))]

    monkeypatch.setattr(transport_mod.asyncio, "wait_for", _fake_wait_for)
    line = await _endpoint_diagnostics("https://api.github.com/repos/o/r")
    assert line == "host=api.github.com ip=140.82.112.3 port=443"


async def test_endpoint_diagnostics_dns_timeout_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A slow or hanging resolver must not stall the event loop while the run is
    # already aborting: the bounded wait_for gives up and the address falls back
    # to "unresolved (timed out)" rather than blocking on socket.getaddrinfo.
    async def _timeout(awaitable: Coroutine[Any, Any, Any], timeout: float) -> object:
        awaitable.close()  # the real wait_for awaits it; close to avoid a warning
        # asyncio.TimeoutError is an alias of the builtin TimeoutError on every
        # supported Python version, so raise what wait_for raises on timeout.
        raise TimeoutError

    monkeypatch.setattr(transport_mod.asyncio, "wait_for", _timeout)
    line = await _endpoint_diagnostics("https://api.github.com/repos/o/r")
    assert line == "host=api.github.com ip=unresolved (timed out) port=443"


def test_parse_retry_after_delta_seconds() -> None:
    # The common GitHub form: an integer number of seconds.
    assert _parse_retry_after("30") == 30.0
    assert _parse_retry_after(" 5 ") == 5.0
    # Absent or empty yields None (not rate limited via this header).
    assert _parse_retry_after(None) is None
    assert _parse_retry_after("") is None


def test_parse_retry_after_http_date_does_not_raise() -> None:
    # RFC 7231 permits an HTTP-date; float() would raise ValueError on it and
    # crash rate-limit handling. A future date yields a positive wait; a past
    # date clamps to 0.0; an unparsable value yields None.
    future = "Wed, 21 Oct 2099 07:28:00 GMT"
    secs = _parse_retry_after(future)
    assert secs is not None and secs > 0.0
    assert _parse_retry_after("Wed, 21 Oct 1999 07:28:00 GMT") == 0.0
    assert _parse_retry_after("not-a-date") is None


@respx.mock
async def test_external_transport_failure_degrades_not_raises(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A transport failure to the third-party Scorecard API must NOT abort the
    # whole run; it degrades that one signal to an indeterminate 503 so a
    # flaky external dependency never blocks the GitHub report.
    async def _fake_sleep(delay: float) -> None:
        return None

    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _fake_sleep
    )
    respx.get(url__startswith=f"{SCORECARD}/projects/github.com/o/r").mock(
        side_effect=httpx.ConnectError("boom")
    )
    status, score = await client.scorecard_score("o", "r")
    assert status == 503
    assert score is None


@respx.mock
async def test_rejected_credentials_raise_auth_error(client: GitHubClient) -> None:
    # A 401 condemns every remaining read, so degrading it would render the
    # whole report as "no data" / "all clean" -- a false negative a scheduled
    # run would publish over a good report.
    respx.get(f"{API}/repos/o/r/secret-scanning/alerts").mock(
        return_value=httpx.Response(401, json={"message": "Bad credentials"})
    )
    with pytest.raises(AuthError) as excinfo:
        await client.secret_scanning_status("o", "r")
    message = str(excinfo.value)
    assert "401" in message
    # The message has to name the remedy: the operator's next action is to
    # check the token, not to retry.
    assert "expired" in message or "revoked" in message


async def test_auth_error_is_a_network_error() -> None:
    # Callers that already abort on an unusable API keep aborting without
    # having to learn about the new type.
    assert issubclass(AuthError, NetworkError)


@respx.mock
async def test_rejected_credentials_are_not_retried(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Retrying rejected credentials cannot help and only delays the abort.
    slept: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        slept.append(delay)

    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _fake_sleep
    )
    route = respx.get(f"{API}/repos/o/r/secret-scanning/alerts").mock(
        return_value=httpx.Response(401)
    )
    with pytest.raises(AuthError):
        await client.secret_scanning_status("o", "r")
    assert route.call_count == 1
    assert slept == []


@respx.mock
async def test_external_401_does_not_abort_the_run(client: GitHubClient) -> None:
    # The Scorecard endpoint is unauthenticated and third-party: whatever it
    # says about credentials tells us nothing about the GitHub token, so it
    # degrades that one signal instead of aborting.
    respx.get(url__startswith=f"{SCORECARD}/projects/github.com/o/r").mock(
        return_value=httpx.Response(401)
    )
    status, score = await client.scorecard_score("o", "r")
    assert status == 401
    assert score is None


@respx.mock
async def test_org_workflow_rulesets(client: GitHubClient) -> None:
    respx.get(url__regex=r"orgs/o/rulesets($|\?)").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "id": 1,
                    "name": "Zizmor scans",
                    "target": "branch",
                    "enforcement": "active",
                },
                {
                    "id": 2,
                    "name": "Evaluate only",
                    "target": "branch",
                    "enforcement": "evaluate",
                },
            ],
        )
    )
    respx.get(f"{API}/orgs/o/rulesets/1").mock(
        return_value=httpx.Response(
            200,
            json={
                "name": "Zizmor scans",
                "enforcement": "active",
                "rules": [{"type": "workflows", "parameters": {"workflows": []}}],
            },
        )
    )
    status, details = await client.org_workflow_rulesets("o")
    assert status == 200
    # Only the active ruleset's detail is fetched; the evaluate-only one is skipped.
    assert [d["name"] for d in details] == ["Zizmor scans"]


@respx.mock
async def test_org_workflow_rulesets_forbidden(client: GitHubClient) -> None:
    respx.get(url__regex=r"orgs/o/rulesets($|\?)").mock(
        return_value=httpx.Response(403, headers={"x-ratelimit-remaining": "4999"})
    )
    status, details = await client.org_workflow_rulesets("o")
    assert status == 403
    assert details == []


@respx.mock
async def test_repo_branch_rules(client: GitHubClient) -> None:
    respx.get(f"{API}/repos/o/r/rules/branches/main").mock(
        return_value=httpx.Response(200, json=[{"type": "workflows", "parameters": {}}])
    )
    status, rules = await client.repo_branch_rules("o", "r", "main")
    assert status == 200
    assert rules[0]["type"] == "workflows"


# --------------------------------------------------------------------------- #
# Dependabot posture + release/tag freshness probes
# --------------------------------------------------------------------------- #
@respx.mock
async def test_automated_security_fixes_enabled(client: GitHubClient) -> None:
    respx.get(f"{API}/repos/o/r/automated-security-fixes").mock(
        return_value=httpx.Response(200, json={"enabled": True, "paused": False})
    )
    assert await client.automated_security_fixes("o", "r") is True


@respx.mock
async def test_automated_security_fixes_404_is_disabled(client: GitHubClient) -> None:
    respx.get(f"{API}/repos/o/r/automated-security-fixes").mock(
        return_value=httpx.Response(404)
    )
    assert await client.automated_security_fixes("o", "r") is False


@respx.mock
async def test_automated_security_fixes_error_is_indeterminate(
    client: GitHubClient,
) -> None:
    respx.get(f"{API}/repos/o/r/automated-security-fixes").mock(
        return_value=httpx.Response(403, headers={"x-ratelimit-remaining": "4999"})
    )
    assert await client.automated_security_fixes("o", "r") is None


@respx.mock
async def test_private_vulnerability_reporting_enabled(client: GitHubClient) -> None:
    respx.get(f"{API}/repos/o/r/private-vulnerability-reporting").mock(
        return_value=httpx.Response(200, json={"enabled": True})
    )
    assert await client.private_vulnerability_reporting("o", "r") is True


@respx.mock
async def test_private_vulnerability_reporting_disabled(client: GitHubClient) -> None:
    respx.get(f"{API}/repos/o/r/private-vulnerability-reporting").mock(
        return_value=httpx.Response(200, json={"enabled": False})
    )
    assert await client.private_vulnerability_reporting("o", "r") is False


@respx.mock
async def test_private_vulnerability_reporting_error_is_indeterminate(
    client: GitHubClient,
) -> None:
    # Any non-200 (e.g. 404 or 422) is treated as indeterminate rather than a
    # confirmed disabled; 422 here is just a representative error status.
    respx.get(f"{API}/repos/o/r/private-vulnerability-reporting").mock(
        return_value=httpx.Response(422, headers={"x-ratelimit-remaining": "4999"})
    )
    assert await client.private_vulnerability_reporting("o", "r") is None


@respx.mock
async def test_code_quality_setup_reads_state_and_languages(
    client: GitHubClient,
) -> None:
    respx.get(f"{API}/repos/o/r/code-quality/setup").mock(
        return_value=httpx.Response(
            200, json={"state": "configured", "languages": ["python", "go"]}
        )
    )
    setup = await client.code_quality_setup("o", "r")
    assert setup is not None
    assert setup.configured is True
    assert setup.languages == frozenset({"python", "go"})


@respx.mock
async def test_code_quality_setup_off_without_languages(client: GitHubClient) -> None:
    respx.get(f"{API}/repos/o/r/code-quality/setup").mock(
        return_value=httpx.Response(
            200, json={"state": "not-configured", "languages": []}
        )
    )
    setup = await client.code_quality_setup("o", "r")
    assert setup is not None
    assert (setup.configured, setup.languages) == (False, frozenset())


@pytest.mark.parametrize(
    "response",
    [
        # The token may not read the setup, or Code Quality is not available
        # to the repository: unreadable, never "off".
        httpx.Response(403, headers={"x-ratelimit-remaining": "4999"}),
        httpx.Response(404),
        # An undocumented state is not a reading either.
        httpx.Response(200, json={"state": "updating"}),
    ],
)
@respx.mock
async def test_code_quality_setup_unreadable(
    client: GitHubClient, response: httpx.Response
) -> None:
    respx.get(f"{API}/repos/o/r/code-quality/setup").mock(return_value=response)
    assert await client.code_quality_setup("o", "r") is None


# --------------------------------------------------------------------------- #
# Remediation writes
# --------------------------------------------------------------------------- #
@respx.mock
async def test_enable_dependabot_alerts_ok(client: GitHubClient) -> None:
    route = respx.put(f"{API}/repos/o/r/vulnerability-alerts").mock(
        return_value=httpx.Response(204)
    )
    ok, note = await client.enable_dependabot_alerts("o", "r")
    assert route.called
    assert ok is True
    assert note == ""


@respx.mock
async def test_enable_dependabot_alerts_failure_carries_note(
    client: GitHubClient,
) -> None:
    respx.put(f"{API}/repos/o/r/vulnerability-alerts").mock(
        return_value=httpx.Response(403, json={"message": "Forbidden"})
    )
    ok, note = await client.enable_dependabot_alerts("o", "r")
    assert ok is False
    assert note.startswith("403")
    assert "Forbidden" in note


@respx.mock
async def test_enable_dependabot_security_updates_enables_alerts_first(
    client: GitHubClient,
) -> None:
    alerts = respx.put(f"{API}/repos/o/r/vulnerability-alerts").mock(
        return_value=httpx.Response(204)
    )
    fixes = respx.put(f"{API}/repos/o/r/automated-security-fixes").mock(
        return_value=httpx.Response(204)
    )
    ok, note = await client.enable_dependabot_security_updates("o", "r")
    assert alerts.called and fixes.called
    assert ok is True
    assert note == ""


@respx.mock
async def test_enable_dependabot_security_updates_aborts_when_alerts_fail(
    client: GitHubClient,
) -> None:
    respx.put(f"{API}/repos/o/r/vulnerability-alerts").mock(
        return_value=httpx.Response(403, json={"message": "nope"})
    )
    fixes = respx.put(f"{API}/repos/o/r/automated-security-fixes").mock(
        return_value=httpx.Response(204)
    )
    ok, note = await client.enable_dependabot_security_updates("o", "r")
    assert ok is False
    # The prerequisite failed, so the security-updates write is never attempted.
    assert not fixes.called
    assert note.startswith("vulnerability-alerts -> 403")


@respx.mock
async def test_enable_private_vulnerability_reporting_ok(
    client: GitHubClient,
) -> None:
    route = respx.put(f"{API}/repos/o/r/private-vulnerability-reporting").mock(
        return_value=httpx.Response(204)
    )
    ok, note = await client.enable_private_vulnerability_reporting("o", "r")
    assert route.called
    assert ok is True
    assert note == ""


@respx.mock
async def test_enable_codeql_default_setup_accepts_202(
    client: GitHubClient,
) -> None:
    route = respx.patch(f"{API}/repos/o/r/code-scanning/default-setup").mock(
        return_value=httpx.Response(202, json={"run_id": 1})
    )
    ok, note = await client.enable_codeql_default_setup("o", "r")
    assert route.called
    assert ok is True
    assert note == "accepted (async)"


@respx.mock
async def test_enable_codeql_default_setup_accepts_200(
    client: GitHubClient,
) -> None:
    # A synchronous update returns 200 OK; treat it as success with no
    # async hint.
    route = respx.patch(f"{API}/repos/o/r/code-scanning/default-setup").mock(
        return_value=httpx.Response(200, json={"state": "configured"})
    )
    ok, note = await client.enable_codeql_default_setup("o", "r")
    assert route.called
    assert ok is True
    assert note == ""


@respx.mock
async def test_enable_codeql_default_setup_reports_unsupported(
    client: GitHubClient,
) -> None:
    # A repo with no CodeQL-supported languages returns a 4xx; non-fatal.
    respx.patch(f"{API}/repos/o/r/code-scanning/default-setup").mock(
        return_value=httpx.Response(422, json={"message": "no languages"})
    )
    ok, note = await client.enable_codeql_default_setup("o", "r")
    assert ok is False
    assert note.startswith("422")


@respx.mock
async def test_enable_secret_scanning_ok(client: GitHubClient) -> None:
    route = respx.patch(f"{API}/repos/o/r").mock(
        return_value=httpx.Response(200, json={"name": "r"})
    )
    ok, note = await client.enable_secret_scanning("o", "r")
    assert route.called
    assert ok is True
    assert note == ""


@respx.mock
async def test_enable_secret_scanning_failure_carries_note(
    client: GitHubClient,
) -> None:
    respx.patch(f"{API}/repos/o/r").mock(
        return_value=httpx.Response(403, json={"message": "Forbidden"})
    )
    ok, note = await client.enable_secret_scanning("o", "r")
    assert ok is False
    assert note.startswith("403")


@respx.mock
async def test_enable_auto_merge_ok(client: GitHubClient) -> None:
    route = respx.patch(f"{API}/repos/o/r").mock(
        return_value=httpx.Response(200, json={"name": "r"})
    )
    ok, note = await client.enable_auto_merge("o", "r")
    assert route.called
    assert json.loads(route.calls.last.request.content) == {"allow_auto_merge": True}
    assert ok is True
    assert note == ""


@respx.mock
async def test_enable_auto_merge_failure_carries_note(client: GitHubClient) -> None:
    # An archived repository rejects the patch; reported, not retried.
    respx.patch(f"{API}/repos/o/r").mock(
        return_value=httpx.Response(403, json={"message": "Repository was archived"})
    )
    ok, note = await client.enable_auto_merge("o", "r")
    assert ok is False
    assert note.startswith("403")


_CQ_SETUP = f"{API}/repos/o/r/code-quality/setup"


@respx.mock
@pytest.mark.parametrize(("status", "note"), [(202, "accepted (async)"), (200, "")])
async def test_enable_code_quality_ok(
    client: GitHubClient, status: int, note: str
) -> None:
    route = respx.patch(_CQ_SETUP).mock(
        return_value=httpx.Response(status, json={"run_id": 1, "run_url": "u"})
    )
    assert await client.enable_code_quality("o", "r", ("python", "go")) == (
        True,
        note,
    )
    # The whole language list goes with the state, in the order given.
    assert json.loads(route.calls.last.request.content) == {
        "state": "configured",
        "languages": ["python", "go"],
    }


@respx.mock
async def test_enable_code_quality_update_in_progress(client: GitHubClient) -> None:
    respx.patch(_CQ_SETUP).mock(return_value=httpx.Response(409, json={}))
    ok, note = await client.enable_code_quality("o", "r", ("python",))
    assert ok is False
    assert note == "409 a Code Quality update is already in progress"


@respx.mock
async def test_enable_code_quality_forbidden_carries_note(
    client: GitHubClient,
) -> None:
    respx.patch(_CQ_SETUP).mock(
        return_value=httpx.Response(403, json={"message": "Code Quality not enabled"})
    )
    ok, note = await client.enable_code_quality("o", "r", ("python",))
    assert ok is False
    assert note.startswith("403")


# --------------------------------------------------------------------------- #
# Batched per-repo GraphQL prefetch
# --------------------------------------------------------------------------- #
def _graph_repo_node(
    *,
    enabled: bool | None = True,
    auto_merge: bool | None = True,
    config_text: str | None = None,
    tag_target: dict | None = None,
    # A GraphQL list entry can be null (a sub-object that errored), so the
    # release nodes are deliberately nullable here. Sequence (not list) keeps
    # the parameter covariant, so a list of concretely-typed dicts is accepted.
    releases: Sequence[dict | None] | None = None,
    latest_release: dict | None = None,
    pull_requests: Sequence[dict | str | None] | None = None,
    pull_request_total: int | None = None,
) -> dict:
    """Build one repository alias node as the batched query returns it."""
    return {
        "hasVulnerabilityAlertsEnabled": enabled,
        "autoMergeAllowed": auto_merge,
        "dependabotConfig": (
            {"text": config_text} if config_text is not None else None
        ),
        "tags": {"nodes": [{"target": tag_target}] if tag_target else []},
        "latestRelease": latest_release,
        "releases": {"nodes": list(releases or [])},
        "pullRequests": {
            "totalCount": (
                pull_request_total
                if pull_request_total is not None
                else len(pull_requests or [])
            ),
            "nodes": list(pull_requests or []),
        },
    }


@respx.mock
async def test_repo_graph_batch_parses_aliases(client: GitHubClient) -> None:
    # r0: lightweight tag, a config, a latest release plus a newer pre-release;
    # r1: a null alias (unreadable) -> defaults.
    v090 = {
        "tagName": "v0.9.0",
        "isLatest": True,
        "isPrerelease": False,
        "isDraft": False,
        "immutable": False,
        "publishedAt": "2026-01-01T00:00:00Z",
        "createdAt": "2026-01-01T00:00:00Z",
    }
    r0 = _graph_repo_node(
        enabled=True,
        config_text="version: 2\n",
        tag_target={"__typename": "Commit", "committedDate": "2025-12-31T00:00:00Z"},
        latest_release=v090,
        releases=[
            {
                "tagName": "v1.0.0-alpha1",
                "isLatest": False,
                "isPrerelease": True,
                "isDraft": False,
                "immutable": False,
                "publishedAt": "2026-02-01T00:00:00Z",
                "createdAt": "2026-02-01T00:00:00Z",
            },
            v090,
            {
                "tagName": "draft",
                "isLatest": False,
                "isPrerelease": False,
                "isDraft": True,
                "immutable": False,
                "publishedAt": None,
                "createdAt": "2026-03-01T00:00:00Z",
            },
        ],
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": r0, "r1": None}})
    )
    out = await client.repo_graph_batch("o", ["a", "b"])

    a = out["a"]
    assert a.dependabot_alerts_enabled is True
    assert a.dependabot_config == "version: 2\n"
    assert a.latest_tag_at is not None and a.latest_tag_at.year == 2025
    # The latest release carries the (latest) badge; the newer pre-release is the
    # last published. The draft is excluded entirely.
    assert a.latest_release is not None and a.latest_release.tag == "v0.9.0"
    assert a.latest_release.is_latest is True
    assert a.last_published_release is not None
    assert a.last_published_release.tag == "v1.0.0-alpha1"
    assert a.latest_release_at is not None and a.latest_release_at.month == 1

    # A null alias degrades to unreadable defaults rather than being
    # mislabelled with confident negatives (e.g. "never released").
    b = out["b"]
    assert b.unreadable is True
    assert a.unreadable is False
    assert b.dependabot_alerts_enabled is None
    assert b.latest_release is None
    assert b.dependabot_config is None


@respx.mock
async def test_repo_graph_batch_latest_outside_window(client: GitHubClient) -> None:
    # Regression: the bounded releases window is full of newer draft and
    # pre-release entries, none flagged isLatest, so the "Latest" release would
    # be missed if derived from the window alone. The authoritative
    # latestRelease field must still populate latest_release / latest_release_at.
    window = [
        {
            "tagName": f"v2.0.0-rc{i}",
            "isLatest": False,
            "isPrerelease": True,
            "isDraft": False,
            "immutable": False,
            "publishedAt": f"2026-05-{i:02d}T00:00:00Z",
            "createdAt": f"2026-05-{i:02d}T00:00:00Z",
        }
        for i in range(1, 26)
    ]
    latest = {
        "tagName": "v1.5.0",
        "isLatest": True,
        "isPrerelease": False,
        "isDraft": False,
        "immutable": True,
        "publishedAt": "2026-01-15T00:00:00Z",
        "createdAt": "2026-01-15T00:00:00Z",
    }
    node = _graph_repo_node(latest_release=latest, releases=window)
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])

    a = out["a"]
    # Latest comes from latestRelease, not the window, and carries the badge.
    assert a.latest_release is not None
    assert a.latest_release.tag == "v1.5.0"
    assert a.latest_release.is_latest is True
    assert a.latest_release.immutable is True
    assert a.latest_release_at is not None and a.latest_release_at.month == 1
    # The newest published entry overall is still surfaced as last-published.
    assert a.last_published_release is not None
    assert a.last_published_release.tag == "v2.0.0-rc25"


@respx.mock
@pytest.mark.parametrize(
    ("allowed", "expected"),
    [(True, True), (False, False), (None, None)],
)
async def test_repo_graph_batch_reads_auto_merge(
    client: GitHubClient, allowed: bool | None, expected: bool | None
) -> None:
    # The auto-merge setting rides the batched prefetch rather than a probe of
    # its own, so the query must actually ask for the field: a fragment that
    # dropped it would leave the parser reading an absent key and reporting
    # every repository as indeterminate, which renders as an empty table rather
    # than an error.
    node = _graph_repo_node(auto_merge=allowed)
    route = respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    sent = json.loads(route.calls.last.request.content)
    assert "autoMergeAllowed" in sent["query"]
    assert out["a"].auto_merge_allowed is expected


@respx.mock
async def test_repo_graph_batch_reads_linguist_languages(
    client: GitHubClient,
) -> None:
    # Code Quality applicability comes from these names, so the fragment must
    # ask for them; a repository whose connection is missing reads as unknown,
    # not as one holding no language.
    # One holding more languages than the window returned reads as unknown
    # too: a supported language past the window would otherwise go unseen.
    last = {"hasNextPage": False}
    node = _graph_repo_node()
    node["languages"] = {
        "pageInfo": last,
        "nodes": [{"name": "Python"}, {"name": "Shell"}, None],
    }
    empty = _graph_repo_node()
    empty["languages"] = {"pageInfo": last, "nodes": []}
    many = _graph_repo_node()
    many["languages"] = {
        "pageInfo": {"hasNextPage": True},
        "nodes": [{"name": f"Lang{i}"} for i in range(20)],
    }
    route = respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "r0": node,
                    "r1": empty,
                    "r2": _graph_repo_node(),
                    "r3": many,
                }
            },
        )
    )
    out = await client.repo_graph_batch("o", ["a", "none", "unread", "many"])
    sent = json.loads(route.calls.last.request.content)
    assert (
        "languages(first: 20) { pageInfo { hasNextPage } nodes { name } }"
        in sent["query"]
    )
    assert out["a"].languages == ("Python", "Shell")
    assert out["none"].languages == ()
    assert out["unread"].languages is None
    assert out["many"].languages is None


@respx.mock
async def test_repo_graph_batch_reads_head_commit_date(client: GitHubClient) -> None:
    # The CodeQL stale check measures every configuration against this date,
    # so it must ride the prefetch; an empty repository has no head at all.
    node = _graph_repo_node()
    node["defaultBranchRef"] = {"target": {"committedDate": "2026-09-24T07:26:37Z"}}
    route = respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200, json={"data": {"r0": node, "r1": _graph_repo_node()}}
        )
    )
    out = await client.repo_graph_batch("o", ["a", "empty"])
    sent = json.loads(route.calls.last.request.content)
    assert "defaultBranchRef" in sent["query"]
    head = out["a"].head_committed_at
    assert head is not None and (head.month, head.day) == (9, 24)
    assert out["empty"].head_committed_at is None


# --------------------------------------------------------------------------- #
# CodeQL scan health
# --------------------------------------------------------------------------- #
def _analysis(category: str, key: str, created: str) -> dict:
    return {"category": category, "analysis_key": key, "created_at": created}


_DEFAULT_KEY = "dynamic/github-code-scanning/codeql:analyze"
_ADVANCED_KEY = ".github/workflows/codeql.yml:analyze"
_ADVANCED_CATEGORY = f"{_ADVANCED_KEY}/build-mode:none/language:python"


@respx.mock
async def test_codeql_configurations_walks_the_whole_history(
    client: GitHubClient,
) -> None:
    # The stale configuration's last upload sits on the second page, beneath
    # the live one's newer analyses: stopping at page one would miss exactly
    # the configuration the check exists to find.
    base = f"{API}/repos/o/r/code-scanning/analyses"
    route = respx.get(base).mock(
        side_effect=[
            # The unfiltered first page is full, so it cannot answer alone.
            httpx.Response(
                200,
                json=[
                    _analysis(_ADVANCED_CATEGORY, _ADVANCED_KEY, "2026-09-24T07:27:48Z")
                ]
                * 100,
                headers={"link": f'<{base}?page=2>; rel="next"'},
            ),
            httpx.Response(
                200,
                json=[
                    _analysis(
                        _ADVANCED_CATEGORY, _ADVANCED_KEY, "2026-09-24T07:27:48Z"
                    ),
                    _analysis(
                        _ADVANCED_CATEGORY, _ADVANCED_KEY, "2026-09-23T13:16:30Z"
                    ),
                ],
                headers={"link": f'<{base}?page=2>; rel="next"'},
            ),
            httpx.Response(
                200,
                json=[
                    _analysis(
                        "/language:actions", _DEFAULT_KEY, "2026-06-24T14:08:00Z"
                    ),
                    _analysis(
                        "/language:actions", _DEFAULT_KEY, "2026-06-20T10:00:00Z"
                    ),
                ],
            ),
        ]
    )
    status, configs = await client.codeql_configurations("o", "r", "main")

    walk = route.calls[1].request.url.params
    assert (walk["tool_name"], walk["ref"]) == ("CodeQL", "refs/heads/main")
    assert status == 200
    by_language = {c.language: c for c in configs}
    assert set(by_language) == {"python", "actions"}
    actions, python = by_language["actions"], by_language["python"]
    assert actions.last_scan_at is not None and python.last_scan_at is not None
    assert actions.last_scan_at.date().isoformat() == "2026-06-24"
    assert python.last_scan_at.day == 24


@respx.mock
async def test_codeql_configurations_partial_walk_reports_failure(
    client: GitHubClient,
) -> None:
    # A later page failing leaves configurations unseen, so the status must
    # say so rather than let a partial history pass for a complete one.
    base = f"{API}/repos/o/r/code-scanning/analyses"
    respx.get(base).mock(
        side_effect=[
            httpx.Response(
                200,
                json=[
                    _analysis("/language:python", _DEFAULT_KEY, "2026-09-01T00:00:00Z")
                ]
                * 100,
            ),
            httpx.Response(
                200,
                json=[
                    _analysis("/language:python", _DEFAULT_KEY, "2026-09-01T00:00:00Z")
                ],
                headers={"link": f'<{base}?page=2>; rel="next"'},
            ),
            httpx.Response(403, headers={"x-ratelimit-remaining": "4999"}),
        ]
    )
    status, _configs = await client.codeql_configurations("o", "r", "main")
    assert status == 403


@respx.mock
async def test_codeql_configurations_answered_from_a_complete_page(
    client: GitHubClient,
) -> None:
    # A history that fits the cached page is filtered in memory to CodeQL
    # analyses of the branch: no filtered walk is issued at all.
    base = f"{API}/repos/o/r/code-scanning/analyses"
    route = respx.get(base).mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    **_analysis(
                        "/language:python", _DEFAULT_KEY, "2026-09-01T00:00:00Z"
                    ),
                    "tool": {"name": "CodeQL"},
                    "ref": "refs/heads/main",
                },
                {
                    **_analysis("/language:go", _DEFAULT_KEY, "2026-09-01T00:00:00Z"),
                    "tool": {"name": "CodeQL"},
                    "ref": "refs/heads/feature",
                },
                {
                    **_analysis("/language:ruby", _DEFAULT_KEY, "2026-09-01T00:00:00Z"),
                    "tool": {"name": "zizmor"},
                    "ref": "refs/heads/main",
                },
            ],
        )
    )
    status, configs = await client.codeql_configurations("o", "r", "main")
    assert status == 200
    assert [c.language for c in configs] == ["python"]
    assert route.call_count == 1


@respx.mock
async def test_codeql_default_setup_parses_state_and_languages(
    client: GitHubClient,
) -> None:
    respx.get(f"{API}/repos/o/r/code-scanning/default-setup").mock(
        return_value=httpx.Response(
            200,
            json={"state": "not-configured", "languages": ["actions", "typescript"]},
        )
    )
    setup = await client.codeql_default_setup("o", "r")
    assert setup is not None
    assert setup.configured is False
    # The API names TypeScript alone; CodeQL scans it as javascript-typescript.
    assert setup.languages == frozenset({"actions", "javascript-typescript"})


@respx.mock
async def test_codeql_default_setup_unreadable_is_none(client: GitHubClient) -> None:
    respx.get(f"{API}/repos/o/r/code-scanning/default-setup").mock(
        return_value=httpx.Response(403, headers={"x-ratelimit-remaining": "4999"})
    )
    assert await client.codeql_default_setup("o", "r") is None


@respx.mock
@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (200, {"state": "disabled_manually"}, "disabled_manually"),
        (403, {"message": "Forbidden"}, None),
    ],
)
async def test_workflow_state(
    client: GitHubClient, status: int, body: dict, expected: str | None
) -> None:
    # The workflow is looked up by file name, which the API accepts in place
    # of its numeric id.
    route = respx.get(f"{API}/repos/o/r/actions/workflows/codeql.yaml").mock(
        return_value=httpx.Response(
            status, json=body, headers={"x-ratelimit-remaining": "4999"}
        )
    )
    state = await client.workflow_state("o", "r", ".github/workflows/codeql.yaml")
    assert route.called
    assert state == expected


_CONTENTS = f"{API}/repos/o/r/contents"


def _no_such_workflow() -> None:
    respx.get(f"{API}/repos/o/r/actions/workflows/codeql.yaml").mock(
        return_value=httpx.Response(404, json={"message": "Not Found"})
    )


@respx.mock
@pytest.mark.parametrize(
    ("file", "root", "expected"),
    [
        # The file is gone, in a repository the token can read: removed.
        (httpx.Response(404), httpx.Response(200, json=[]), "missing"),
        # The file is there after all, so the workflow 404 hid something.
        (httpx.Response(200, json={"name": "codeql.yaml"}), None, None),
        # Nothing readable either way: GitHub masks missing access as 404.
        (httpx.Response(404), httpx.Response(404), None),
        (httpx.Response(403, headers={"x-ratelimit-remaining": "4999"}), None, None),
    ],
    ids=["absent", "present", "masked", "forbidden"],
)
async def test_workflow_404_is_missing_only_when_confirmed(
    client: GitHubClient,
    file: httpx.Response,
    root: httpx.Response | None,
    expected: str | None,
) -> None:
    # "missing" lets cleanup treat a configuration as orphaned and delete it,
    # so a 404 is confirmed by reading the exact file path. A directory
    # listing is never used: the contents API caps one at 1,000 entries, and
    # a truncated listing could omit a workflow that exists.
    _no_such_workflow()
    exact = respx.get(f"{_CONTENTS}/.github/workflows/codeql.yaml").mock(
        return_value=file
    )
    listing = respx.get(f"{_CONTENTS}/.github/workflows")
    if root is not None:
        respx.get(f"{_CONTENTS}/").mock(return_value=root)
    state = await client.workflow_state("o", "r", ".github/workflows/codeql.yaml")
    assert state == expected
    assert exact.called
    assert not listing.called


@respx.mock
async def test_repo_graph_batch_annotated_tag(client: GitHubClient) -> None:
    node = _graph_repo_node(
        tag_target={
            "__typename": "Tag",
            "target": {"committedDate": "2025-06-01T00:00:00Z"},
        },
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].latest_tag_at is not None
    assert out["a"].latest_tag_at.month == 6


@respx.mock
async def test_repo_graph_batch_null_tag_node(client: GitHubClient) -> None:
    # GraphQL connection nodes can be null (e.g. a sub-object errored). A null
    # tag node must degrade to no tag date, not abort the whole collection.
    node = _graph_repo_node()
    node["tags"] = {"nodes": [None]}
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].latest_tag_at is None


@respx.mock
async def test_repo_graph_batch_null_release_node(client: GitHubClient) -> None:
    # GraphQL list entries can be null (e.g. a sub-object errored). A null entry
    # among the release nodes must be skipped, not abort the whole collection.
    good = {
        "tagName": "v1.0.0",
        "isLatest": True,
        "isPrerelease": False,
        "isDraft": False,
        "immutable": True,
        "publishedAt": "2026-01-01T00:00:00Z",
        "createdAt": "2026-01-01T00:00:00Z",
    }
    node = _graph_repo_node(releases=[None, good])
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].last_published_release is not None
    assert out["a"].last_published_release.tag == "v1.0.0"


@respx.mock
async def test_repo_graph_batch_null_immutable_is_indeterminate(
    client: GitHubClient,
) -> None:
    # GitHub's GraphQL ``immutable`` field is nullable; a null/missing value
    # must parse to None (indeterminate), not be coerced to False (mutable).
    null_immutable = {
        "tagName": "v1.0.0",
        "isLatest": True,
        "isPrerelease": False,
        "isDraft": False,
        "immutable": None,
        "publishedAt": "2026-01-01T00:00:00Z",
        "createdAt": "2026-01-01T00:00:00Z",
    }
    node = _graph_repo_node(latest_release=null_immutable, releases=[null_immutable])
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].latest_release is not None
    assert out["a"].latest_release.immutable is None


@respx.mock
async def test_repo_graph_batch_non_200_raises(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The prefetch is load-bearing for whole report sections whose defaults
    # read as confident negatives ("never released"), so a non-200 answer that
    # survives the shared retry/backoff policy must abort the run rather than
    # silently fabricating defaults for the entire batch.
    slept: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        slept.append(delay)

    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _fake_sleep
    )
    route = respx.post(f"{API}/graphql")
    route.mock(return_value=httpx.Response(502))
    with pytest.raises(GraphBatchError) as excinfo:
        await client.repo_graph_batch("o", ["a", "b"])
    # Exhausted the retry budget with exponential backoff before aborting.
    assert route.call_count == 1 + API_MAX_RETRIES
    assert slept == [1.0, 2.0, 4.0]
    assert "502" in str(excinfo.value)
    # The status travels with the error so the collector can tell a failure
    # a smaller batch might survive (this one) from one it cannot.
    assert excinfo.value.status == 502
    assert excinfo.value.splittable is True
    assert isinstance(excinfo.value, NetworkError)
    # Two repositories: the remedy is a smaller batch.
    assert "timed the query out" in str(excinfo.value)
    assert "--graph-batch" in str(excinfo.value)


@respx.mock
async def test_repo_graph_batch_forbidden_is_not_splittable(
    client: GitHubClient,
) -> None:
    # A genuine 403 (no Retry-After, remaining quota) is not retried by the
    # transport and fails identically at any batch size, so the error says so.
    route = respx.post(f"{API}/graphql").mock(return_value=httpx.Response(403))
    with pytest.raises(GraphBatchError) as excinfo:
        await client.repo_graph_batch("o", ["a"])
    assert excinfo.value.status == 403
    assert excinfo.value.splittable is False
    # It failed fast, so the message must not claim a retry budget was spent,
    # and it names the permission check as the likely remedy.
    assert route.call_count == 1
    message = str(excinfo.value)
    assert "exhausting retries" not in message
    assert "permission" in message and "token" in message


@respx.mock
@pytest.mark.parametrize("status", [500, 503])
async def test_repo_graph_batch_persistent_outage_is_not_splittable(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    # Only the gateway-timeout statuses are evidence about the query's size. A
    # 500 or 503 that survives the transport's retries is GitHub being down:
    # splitting would hand every smaller batch a fresh retry budget against an
    # unavailable service, multiplying requests and delaying the abort.
    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _no_sleep
    )
    respx.post(f"{API}/graphql").mock(return_value=httpx.Response(status))
    with pytest.raises(GraphBatchError) as excinfo:
        await client.repo_graph_batch("o", ["a", "b"])
    assert excinfo.value.status == status
    assert excinfo.value.splittable is False
    # An outage is not a size problem, so no smaller batch is suggested.
    assert "outage" in str(excinfo.value)
    assert "--graph-batch" not in str(excinfo.value)


@respx.mock
async def test_repo_graph_batch_gateway_timeout_is_splittable(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 504 is the gateway's own timeout status, so it carries the same meaning
    # as the observed 502: the query ran too long for its size.
    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _no_sleep
    )
    respx.post(f"{API}/graphql").mock(return_value=httpx.Response(504))
    with pytest.raises(GraphBatchError) as excinfo:
        await client.repo_graph_batch("o", ["a", "b"])
    assert excinfo.value.splittable is True


@respx.mock
async def test_server_error_retried_then_succeeds(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A transient 5xx (GitHub infrastructure trouble) must be retried on the
    # shared backoff schedule rather than returned un-retried: an un-retried
    # 502 silently degraded (or falsified) whole report sections.
    slept: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        slept.append(delay)

    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _fake_sleep
    )
    node = _graph_repo_node(enabled=True)
    route = respx.post(f"{API}/graphql")
    route.side_effect = [
        httpx.Response(502),
        httpx.Response(200, json={"data": {"r0": node}}),
    ]
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].dependabot_alerts_enabled is True
    assert out["a"].unreadable is False
    assert slept == [1.0]


@respx.mock
async def test_repo_graph_batch_missing_data_raises(client: GitHubClient) -> None:
    # HTTP 200 with no data object at all is a wholly failed query (e.g. a
    # timed-out batch): same stakes as a non-200, so it must abort the run.
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200, json={"data": None, "errors": [{"message": "timedout"}]}
        )
    )
    with pytest.raises(GraphBatchError) as excinfo:
        await client.repo_graph_batch("o", ["a"])
    assert "no data" in str(excinfo.value)
    # GitHub reports a timed-out query this way too, so it is a size failure
    # the collector may split, and the status records what was answered.
    assert excinfo.value.status == 200
    assert excinfo.value.splittable is True


async def test_repo_graph_batch_empty_names_no_request(client: GitHubClient) -> None:
    # No names means no HTTP call at all (respx is not even engaged here).
    assert await client.repo_graph_batch("o", []) == {}


def _issue_node(
    number: int,
    title: str,
    *,
    created_at: str | None = "2025-01-01T00:00:00Z",
    # A label connection (and its entries) can be null when a sub-object
    # errored, so both are deliberately nullable here.
    labels: Sequence[dict | None] | None = None,
    label_total: int | None = None,
) -> dict:
    """Build one open-issue node as the batched query returns it.

    ``label_total`` mirrors the ``totalCount`` the real query asks for, which
    defaults to the number of labels supplied; pass a larger value to simulate
    an issue carrying more labels than the window returned.
    """
    entries = list(labels or [])
    return {
        "number": number,
        "title": title,
        "createdAt": created_at,
        "labels": {
            "totalCount": len(entries) if label_total is None else label_total,
            "nodes": entries,
        },
    }


@respx.mock
async def test_repo_graph_batch_parses_open_issues(client: GitHubClient) -> None:
    # The issues connection is ordered oldest-first, so the window's first entry
    # is the oldest open issue and labels arrive as a flat, ordered tuple.
    node = _graph_repo_node()
    node["issues"] = {
        "totalCount": 3,
        "nodes": [
            _issue_node(
                7,
                "Oldest thing",
                created_at="2023-03-04T05:06:07Z",
                labels=[{"name": "bug"}, {"name": "help wanted"}],
            ),
            _issue_node(11, "Middle thing", created_at="2024-06-01T00:00:00Z"),
            _issue_node(
                12,
                "Newest thing",
                created_at="2025-09-09T00:00:00Z",
                labels=[{"name": "enhancement"}],
            ),
        ],
    }
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])

    a = out["a"]
    assert a.open_issues == 3
    assert [i.number for i in a.issues] == [7, 11, 12]
    assert [i.title for i in a.issues] == [
        "Oldest thing",
        "Middle thing",
        "Newest thing",
    ]
    # Labels flatten to their names, preserving GraphQL's order.
    assert a.issues[0].labels == ("bug", "help wanted")
    assert a.issues[1].labels == ()
    assert a.issues[2].labels == ("enhancement",)
    oldest = a.issues[0].created_at
    assert oldest is not None
    assert (oldest.year, oldest.month, oldest.day) == (2023, 3, 4)


@respx.mock
async def test_repo_graph_batch_issue_window_is_bounded(client: GitHubClient) -> None:
    # A large backlog exceeds the query's page size: totalCount stays
    # authoritative while the parsed window is capped at what GitHub returned.
    node = _graph_repo_node()
    node["issues"] = {
        "totalCount": 4321,
        "nodes": [_issue_node(i, f"issue {i}") for i in range(1, 101)],
    }
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])

    a = out["a"]
    assert a.open_issues == 4321
    assert len(a.issues) == 100


@respx.mock
async def test_repo_graph_batch_null_issues_object(client: GitHubClient) -> None:
    # A null issues connection (a failed sub-object) and a wholly absent one
    # must both read as indeterminate rather than as zero open issues, so a
    # backlog nobody could see is never reported as a clean one.
    null_node = _graph_repo_node()
    null_node["issues"] = None
    missing_node = _graph_repo_node()  # no "issues" key at all
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200, json={"data": {"r0": null_node, "r1": missing_node}}
        )
    )
    out = await client.repo_graph_batch("o", ["a", "b"])

    # An unreadable issues connection is indeterminate, not "zero open issues":
    # GitHub nulls this field for a token lacking Issues: read while serving the
    # rest of the repository, so a 0 here would read as a clean backlog.
    assert out["a"].open_issues is None
    assert out["a"].issues == ()
    assert out["b"].open_issues is None
    assert out["b"].issues == ()


@respx.mock
async def test_repo_graph_batch_malformed_issue_entries(client: GitHubClient) -> None:
    # A null node, a node with no usable number, a null labels connection and a
    # null label entry must each be skipped without aborting the whole parse.
    numberless = _issue_node(0, "numberless")
    numberless["number"] = None
    no_labels = _issue_node(9, "null labels")
    no_labels["labels"] = None
    node = _graph_repo_node()
    node["issues"] = {
        "totalCount": 4,
        "nodes": [
            None,
            numberless,
            no_labels,
            _issue_node(10, "partial labels", labels=[None, {"name": "bug"}]),
        ],
    }
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])

    a = out["a"]
    # totalCount is GitHub's, not a count of what survived parsing.
    assert a.open_issues == 4
    assert [i.number for i in a.issues] == [9, 10]
    assert a.issues[0].labels == ()
    # An unreadable labels connection is not an issue without labels: it is
    # indeterminate, so the classifier must treat it as possibly incomplete
    # rather than counting it as a confident triage gap.
    assert a.issues[0].labels_truncated is True
    assert a.issues[1].labels == ("bug",)
    # The two dropped nodes came before any survivor, so the issue now at
    # entry 0 is only the oldest *readable* one -- its age is not the answer
    # the Oldest column asks for.
    assert a.issue_gap == 0


@respx.mock
async def test_repo_graph_batch_keeps_oldest_when_a_later_node_is_dropped(
    client: GitHubClient,
) -> None:
    # A gap after the first survivor costs detail, not the oldest-issue answer.
    node = _graph_repo_node()
    node["issues"] = {"totalCount": 2, "nodes": [_issue_node(1, "oldest"), None]}
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])

    # The gap's position survives parsing, so a filtered table can tell
    # whether it precedes its own first match.
    assert out["a"].issue_gap == 1


@respx.mock
async def test_repo_graph_batch_records_no_gap_when_every_node_parses(
    client: GitHubClient,
) -> None:
    node = _graph_repo_node()
    node["issues"] = {"totalCount": 1, "nodes": [_issue_node(1, "only")]}
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])

    assert out["a"].issue_gap is None


@respx.mock
async def test_repo_graph_batch_unusable_issue_total_is_unknown(
    client: GitHubClient,
) -> None:
    # A totalCount that is absent, null or the wrong type is no reading at all,
    # not a reading of zero -- degrading it to 0 would report a repository whose
    # nodes plainly came back as having no open issues.
    node = _graph_repo_node()
    node["issues"] = {"nodes": [_issue_node(1, "present")]}
    other = _graph_repo_node()
    other["issues"] = {"totalCount": None, "nodes": []}
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node, "r1": other}})
    )
    out = await client.repo_graph_batch("o", ["a", "b"])

    assert out["a"].open_issues is None
    assert len(out["a"].issues) == 1
    assert out["b"].open_issues is None


@respx.mock
async def test_repo_graph_batch_unusable_label_total_marks_truncated(
    client: GitHubClient,
) -> None:
    # Without a usable label totalCount there is no evidence the names we got
    # are all of them, so classification must be treated as uncertain.
    node = _graph_repo_node()
    issue = _issue_node(1, "no label total", labels=[{"name": "bug"}])
    del issue["labels"]["totalCount"]
    node["issues"] = {"totalCount": 1, "nodes": [issue]}
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])

    assert out["a"].issues[0].labels == ("bug",)
    assert out["a"].issues[0].labels_truncated is True


@respx.mock
async def test_repo_graph_batch_marks_a_truncated_label_window(
    client: GitHubClient,
) -> None:
    # totalCount exceeding the labels returned means the issue carries labels
    # the window did not show, which could change how it is classified.
    node = _graph_repo_node()
    node["issues"] = {
        "totalCount": 1,
        "nodes": [
            _issue_node(1, "many labels", labels=[{"name": "bug"}], label_total=9)
        ],
    }
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])

    assert out["a"].issues[0].labels_truncated is True


def _copilot_thread(
    resolved: bool, login: str = "copilot-pull-request-reviewer"
) -> dict:
    """One review thread node, opened by ``login``."""
    return {
        "isResolved": resolved,
        "comments": {"nodes": [{"author": {"__typename": "Bot", "login": login}}]},
    }


def _opinionated_review(
    state: str = "CHANGES_REQUESTED",
    login: str | None = "alice",
    typename: str = "User",
) -> dict:
    """One latest-opinionated-review node, authored by ``login``."""
    return {
        "state": state,
        "author": ({"__typename": typename, "login": login} if login else None),
    }


def _graph_pull_request(
    number: int = 1,
    *,
    login: str | None = "alice",
    typename: str = "User",
    association: str = "MEMBER",
    draft: bool = False,
    mergeable: str | None = "MERGEABLE",
    rollup: str | None = "SUCCESS",
    assignees: Sequence[str] | None = (),
    review_threads: Sequence[dict] | None = (),
    review_thread_total: int | None = None,
    review_decision: str | None = None,
    opinionated_reviews: Sequence[dict] | None = (),
    opinionated_review_total: int | None = None,
) -> dict:
    """Build one pull-request node as the batched query returns it."""
    threads = (
        None
        if review_threads is None
        else {
            "totalCount": (
                len(review_threads)
                if review_thread_total is None
                else review_thread_total
            ),
            "nodes": list(review_threads),
        }
    )
    return {
        "number": number,
        "isDraft": draft,
        "mergeable": mergeable,
        "reviewDecision": review_decision,
        "latestOpinionatedReviews": (
            None
            if opinionated_reviews is None
            else {
                "totalCount": (
                    len(opinionated_reviews)
                    if opinionated_review_total is None
                    else opinionated_review_total
                ),
                "nodes": list(opinionated_reviews),
            }
        ),
        "authorAssociation": association,
        "author": ({"__typename": typename, "login": login} if login else None),
        "assignees": (
            {"nodes": [{"login": name} for name in assignees]}
            if assignees is not None
            else None
        ),
        "reviewThreads": threads,
        "commits": {
            "nodes": [
                {
                    "commit": {
                        "statusCheckRollup": (
                            {"state": rollup} if rollup is not None else None
                        )
                    }
                }
            ]
        },
    }


@respx.mock
async def test_repo_graph_batch_parses_pull_requests(client: GitHubClient) -> None:
    node = _graph_repo_node(
        pull_requests=[
            _graph_pull_request(
                1,
                login="dependabot",
                typename="Bot",
                association="NONE",
                mergeable="CONFLICTING",
                rollup="FAILURE",
            ),
            _graph_pull_request(2, draft=True, assignees=["Alice", "BOB"], rollup=None),
        ],
        pull_request_total=2,
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    first, second = out["a"].pull_requests
    assert out["a"].open_pull_requests == 2
    assert first.author is not None
    assert (first.author.login, first.author.typename) == ("dependabot", "Bot")
    assert first.conflicting is True
    assert first.failing is True
    # Assignee logins are lower-cased at the boundary so the "is this mine?"
    # comparison never has to care which casing GitHub returned.
    assert second.assignees == ("alice", "bob")
    assert second.draft is True
    # No rollup at all is not a pass: nothing has run.
    assert second.failing is None
    assert second.conflicting is False


@respx.mock
async def test_repo_graph_batch_pull_requests_absent_is_unknown(
    client: GitHubClient,
) -> None:
    # A null connection is "never read", which must not read as "none open".
    node = _graph_repo_node()
    node["pullRequests"] = None
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].open_pull_requests is None
    assert out["a"].pull_requests == ()


@respx.mock
async def test_repo_graph_batch_skips_malformed_pull_request_nodes(
    client: GitHubClient,
) -> None:
    # A null entry, a non-dict and an entry without a usable number are not
    # pull requests we can report on; they are skipped rather than aborting
    # the surrounding parse, and the authoritative total still stands.
    node = _graph_repo_node(
        pull_requests=[None, "nonsense", {"isDraft": True}, _graph_pull_request(7)],
        pull_request_total=4,
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].open_pull_requests == 4
    assert [p.number for p in out["a"].pull_requests] == [7]


@respx.mock
async def test_repo_graph_batch_unknown_mergeable_is_not_a_clean_merge(
    client: GitHubClient,
) -> None:
    # GitHub computes mergeability lazily and answers UNKNOWN until it settles,
    # so a cold sweep must report "not established" rather than either answer.
    node = _graph_repo_node(
        pull_requests=[_graph_pull_request(1, mergeable="UNKNOWN")],
        pull_request_total=1,
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].pull_requests[0].conflicting is None


@respx.mock
async def test_repo_graph_batch_parses_unresolved_copilot_feedback(
    client: GitHubClient,
) -> None:
    # The reviewer is identified from the thread's *opening* comment: later
    # replies are commonly the human answering the review, so keying on any
    # comment would credit Copilot with threads it did not raise.
    node = _graph_repo_node(
        pull_requests=[
            _graph_pull_request(1, review_threads=[_copilot_thread(resolved=False)]),
            _graph_pull_request(2, review_threads=[_copilot_thread(resolved=True)]),
            _graph_pull_request(
                3, review_threads=[_copilot_thread(resolved=False, login="alice")]
            ),
            _graph_pull_request(4, review_threads=[]),
        ],
        pull_request_total=4,
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    unresolved, resolved, human, none = out["a"].pull_requests
    assert unresolved.copilot_unresolved is True
    assert resolved.copilot_unresolved is False
    # Another reviewer's open thread is somebody else's backlog.
    assert human.copilot_unresolved is False
    assert none.copilot_unresolved is False


@respx.mock
async def test_repo_graph_batch_truncated_review_threads_are_indeterminate(
    client: GitHubClient,
) -> None:
    # A long review cycle can carry more threads than the window returns. With
    # nothing qualifying inside it, an unresolved thread may sit among the ones
    # never collected, so the run must not claim the pull request is clear --
    # the same rule ``mergeable: UNKNOWN`` follows.
    node = _graph_repo_node(
        pull_requests=[
            _graph_pull_request(
                1,
                review_threads=[_copilot_thread(resolved=True)],
                review_thread_total=40,
            ),
            # A qualifying thread inside the window settles the question, so a
            # truncated window is still a definite answer when it finds one.
            _graph_pull_request(
                2,
                review_threads=[_copilot_thread(resolved=False)],
                review_thread_total=40,
            ),
        ],
        pull_request_total=2,
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    truncated, found = out["a"].pull_requests
    assert truncated.copilot_unresolved is None
    assert found.copilot_unresolved is True


@respx.mock
async def test_repo_graph_batch_unreadable_review_threads_are_indeterminate(
    client: GitHubClient,
) -> None:
    # A null connection is "never read", which must not read as "nothing
    # outstanding".
    node = _graph_repo_node(
        pull_requests=[_graph_pull_request(1, review_threads=None)],
        pull_request_total=1,
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].pull_requests[0].copilot_unresolved is None


@respx.mock
async def test_repo_graph_batch_unusable_thread_total_is_indeterminate(
    client: GitHubClient,
) -> None:
    # Without a usable ``totalCount`` there is no evidence that the returned
    # nodes covered every thread, so "none collected qualified" cannot be
    # promoted to "nothing outstanding".
    absent = _graph_pull_request(1, review_threads=[_copilot_thread(resolved=True)])
    del absent["reviewThreads"]["totalCount"]
    malformed = _graph_pull_request(2, review_threads=[_copilot_thread(resolved=True)])
    malformed["reviewThreads"]["totalCount"] = "lots"
    node = _graph_repo_node(pull_requests=[absent, malformed], pull_request_total=2)
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert [p.copilot_unresolved for p in out["a"].pull_requests] == [None, None]


@respx.mock
async def test_only_changes_requested_counts_as_a_blocking_review(
    client: GitHubClient,
) -> None:
    # An allow-list of the one state that means a reviewer objected, not
    # "anything that is not APPROVED". REVIEW_REQUIRED matters most here: it
    # reports that a branch rule demands a review, which on an organisation that
    # requires review by default is true of nearly every pull request and says
    # nothing about any of them. Writing the rule positively also leaves a state
    # GitHub adds later uncounted rather than pre-counted as a blocker.
    node = _graph_repo_node(
        pull_requests=[
            _graph_pull_request(
                1,
                review_decision="CHANGES_REQUESTED",
                opinionated_reviews=[_opinionated_review()],
            ),
            _graph_pull_request(2, review_decision="REVIEW_REQUIRED"),
            _graph_pull_request(3, review_decision="APPROVED"),
            # An explicit null is a definite False: GitHub reached no blocking
            # verdict, which is not the same as the question going unasked.
            _graph_pull_request(4, review_decision=None),
        ],
        pull_request_total=4,
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert [p.changes_requested for p in out["a"].pull_requests] == [
        True,
        False,
        False,
        False,
    ]


@respx.mock
async def test_an_app_requesting_changes_is_not_a_person(
    client: GitHubClient,
) -> None:
    # ``reviewDecision`` names nobody, and a GitHub App holding pull-request
    # write permission can request changes exactly as a person can -- so the
    # decision alone cannot carry a column that claims to count people. The
    # bounded window of opinionated reviews is what attributes it.
    node = _graph_repo_node(
        pull_requests=[
            _graph_pull_request(
                1,
                review_decision="CHANGES_REQUESTED",
                opinionated_reviews=[
                    _opinionated_review(login="some-policy-bot", typename="Bot")
                ],
            ),
            # A bot's request beside a person's still counts: the person is
            # waiting either way.
            _graph_pull_request(
                2,
                review_decision="CHANGES_REQUESTED",
                opinionated_reviews=[
                    _opinionated_review(login="some-policy-bot", typename="Bot"),
                    _opinionated_review(login="alice"),
                ],
            ),
            # An APPROVED review from a person does not make the bot's request
            # human: only a CHANGES_REQUESTED review can.
            _graph_pull_request(
                3,
                review_decision="CHANGES_REQUESTED",
                opinionated_reviews=[
                    _opinionated_review(login="some-policy-bot", typename="Bot"),
                    _opinionated_review(state="APPROVED", login="alice"),
                ],
            ),
        ],
        pull_request_total=3,
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert [p.changes_requested for p in out["a"].pull_requests] == [
        False,
        True,
        False,
    ]


@respx.mock
async def test_an_unattributable_request_for_changes_is_indeterminate(
    client: GitHubClient,
) -> None:
    # Three ways the attribution can fail, none of which may read as "nobody is
    # waiting": a window that showed only automated requests without covering
    # every reviewer, a request whose author is gone, and an unreadable
    # connection. The gate still applies -- a pull request GitHub does not
    # report changes requested on is a definite False whatever the window says.
    truncated = _graph_pull_request(
        1,
        review_decision="CHANGES_REQUESTED",
        opinionated_reviews=[
            _opinionated_review(login="some-policy-bot", typename="Bot")
        ],
        opinionated_review_total=9,
    )
    no_author = _graph_pull_request(
        2,
        review_decision="CHANGES_REQUESTED",
        opinionated_reviews=[_opinionated_review(login=None)],
    )
    unreadable = _graph_pull_request(
        3, review_decision="CHANGES_REQUESTED", opinionated_reviews=None
    )
    # Truncated, but GitHub says nothing is outstanding: still a definite False.
    gated = _graph_pull_request(
        4,
        review_decision="APPROVED",
        opinionated_reviews=[_opinionated_review(login="alice")],
        opinionated_review_total=9,
    )
    node = _graph_repo_node(
        pull_requests=[truncated, no_author, unreadable, gated],
        pull_request_total=4,
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert [p.changes_requested for p in out["a"].pull_requests] == [
        None,
        None,
        None,
        False,
    ]


@respx.mock
async def test_absent_review_decision_is_indeterminate(
    client: GitHubClient,
) -> None:
    # A field that never arrived is not a reading of "no changes requested".
    # Distinct from the explicit null above, which is one.
    node_pull = _graph_pull_request(1)
    del node_pull["reviewDecision"]
    node = _graph_repo_node(pull_requests=[node_pull], pull_request_total=1)
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].pull_requests[0].changes_requested is None


@respx.mock
async def test_review_thread_window_takes_the_newest_threads(
    client: GitHubClient,
) -> None:
    # Regression, and one no synthetic node can catch: every test above feeds
    # the parser threads it has already chosen, so which threads GitHub would
    # have returned is a property of the query text alone.
    #
    # ``reviewThreads`` is ordered oldest-first and takes no ``orderBy``, so
    # ``first`` would window the threads a review has already worked through --
    # the resolved ones. Observed against a live 115-thread pull request:
    # ``first: 20`` returned nothing unresolved while ``last: 20`` returned both
    # outstanding Copilot threads, so the column read 0 for a pull request
    # plainly waiting on a reply.
    captured: list[str] = []

    def _capture(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content)["query"])
        return httpx.Response(200, json={"data": {"r0": _graph_repo_node()}})

    respx.post(f"{API}/graphql").mock(side_effect=_capture)
    await client.repo_graph_batch("o", ["a"])
    assert f"reviewThreads(last: {queries._REVIEW_THREAD_WINDOW})" in captured[0]


@respx.mock
async def test_pull_request_permission_error_spares_the_rest_of_the_repo(
    client: GitHubClient,
) -> None:
    # A token that cannot read pull requests must lose only that table. The
    # repository's releases, issues, tags and Dependabot posture were read
    # successfully and failing them too would let one optional, permission-
    # sensitive section take the whole report down with it.
    node = _graph_repo_node(enabled=True, config_text="version: 2")
    node["pullRequests"] = None
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {"r0": node},
                "errors": [
                    {
                        "path": ["r0", "pullRequests"],
                        "message": "Resource not accessible by integration",
                    }
                ],
            },
        )
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].unreadable is False
    assert out["a"].dependabot_alerts_enabled is True
    assert out["a"].dependabot_config == "version: 2"
    # Only the pull-request data is unknown.
    assert out["a"].open_pull_requests is None


@respx.mock
async def test_review_thread_error_fails_the_pull_request_connection(
    client: GitHubClient,
) -> None:
    # ``reviewThreads`` is non-null in GitHub's schema
    # (PullRequestReviewThreadConnection!), so a resolver failure there does not
    # arrive as a populated node with a null connection. It propagates up to the
    # nearest nullable ancestor -- the pull-request node -- which arrives null
    # and carries none of its facts. Ignoring the error would silently drop that
    # pull request from every column while totalCount still counted it, so the
    # connection is failed and the repository reported as unknown instead.
    node = _graph_repo_node(
        enabled=True,
        config_text="version: 2",
        pull_requests=[None, _graph_pull_request(8)],
        pull_request_total=2,
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {"r0": node},
                "errors": [
                    {
                        "path": ["r0", "pullRequests", "nodes", 0, "reviewThreads"],
                        "message": "Something went wrong",
                    }
                ],
            },
        )
    )
    out = await client.repo_graph_batch("o", ["a"])
    # The isolation still spares everything the error did not touch.
    assert out["a"].unreadable is False
    assert out["a"].dependabot_alerts_enabled is True
    assert out["a"].dependabot_config == "version: 2"
    # The pull-request data is reported as unknown rather than as a breakdown
    # quietly missing the pull request the error erased.
    assert out["a"].open_pull_requests is None
    assert out["a"].pull_requests == ()


@respx.mock
async def test_other_field_error_still_fails_the_whole_alias(
    client: GitHubClient,
) -> None:
    # The isolation is deliberately narrow: a nulled latestRelease is
    # indistinguishable from "never released", so it still condemns the alias.
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {"r0": _graph_repo_node()},
                "errors": [{"path": ["r0", "latestRelease"], "message": "boom"}],
            },
        )
    )
    out = await client.repo_graph_batch("o", ["a"])
    assert out["a"].unreadable is True


@respx.mock
async def test_viewer_login_ignores_an_automation_account(
    client: GitHubClient,
) -> None:
    # A bot or App has no personal review queue, and its login can legitimately
    # be an assignee, so returning it would populate "Mine" for an account with
    # no inbox -- in exactly the scheduled runs most likely to authenticate
    # this way.
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "viewer": {"__typename": "Bot", "login": "github-actions[bot]"}
                }
            },
        )
    )
    assert await client.viewer_login() == ""


@respx.mock
async def test_viewer_login_returns_a_human_account(client: GitHubClient) -> None:
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200, json={"data": {"viewer": {"__typename": "User", "login": "Alice"}}}
        )
    )
    assert await client.viewer_login() == "alice"


@respx.mock
async def test_org_members_rejects_an_unusable_member_node(
    client: GitHubClient,
) -> None:
    # A null node or one without a login is a member we cannot name, and a
    # member missing from the set reads as an outsider. Dropping it silently
    # would shorten the list while still returning it as authoritative.
    for nodes in ([{"login": "alice"}, None], [{"login": "alice"}, {}]):
        respx.post(f"{API}/graphql").mock(
            return_value=httpx.Response(
                200,
                json={
                    "data": {
                        "organization": {
                            "viewerIsAMember": True,
                            "membersWithRole": {
                                "totalCount": 2,
                                "pageInfo": {
                                    "hasNextPage": False,
                                    "endCursor": None,
                                },
                                "nodes": nodes,
                            },
                        }
                    }
                },
            )
        )
        read = await client.org_members("o")
        assert read.members is None
        assert read.gap is MembershipGap.UNREADABLE


@respx.mock
async def test_org_members_rejects_malformed_page_info(
    client: GitHubClient,
) -> None:
    # Without a usable pageInfo a final page cannot be told from a truncated
    # one, so neither an empty nor a nonempty member list may be trusted.
    malformed: tuple[object, ...] = (
        None,
        {},
        {"hasNextPage": "false"},
        {"hasNextPage": None},
    )
    for page_info in malformed:
        for nodes in ([], [{"login": "alice"}]):
            respx.post(f"{API}/graphql").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "data": {
                            "organization": {
                                "viewerIsAMember": True,
                                "membersWithRole": {
                                    "totalCount": 2,
                                    "pageInfo": page_info,
                                    "nodes": nodes,
                                },
                            }
                        }
                    },
                )
            )
            read = await client.org_members("o")
            assert read.members is None, (page_info, nodes)
            assert read.gap is MembershipGap.UNREADABLE, (page_info, nodes)


@respx.mock
async def test_org_members_rejects_a_response_carrying_graphql_errors(
    client: GitHubClient,
) -> None:
    # GraphQL answers a partially-failed query with HTTP 200, populating what
    # it could alongside an errors array. A shortened member list is
    # indistinguishable from a complete one, so any error condemns the read.
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "organization": {
                        "viewerIsAMember": True,
                        "membersWithRole": {
                            "totalCount": 2,
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                            "nodes": [{"login": "alice"}],
                        },
                    }
                },
                "errors": [{"message": "something was not readable"}],
            },
        )
    )
    read = await client.org_members("o")
    assert read.members is None
    assert read.gap is MembershipGap.UNREADABLE


@respx.mock
async def test_org_members_outside_viewer_is_unknown_not_partial(
    client: GitHubClient,
) -> None:
    # membersWithRole is visibility-filtered rather than access-controlled: a
    # non-member gets a valid connection holding only the *public* members,
    # with no error and a matching totalCount. Trusting it would report every
    # private member as an outsider.
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "organization": {
                        "viewerIsAMember": False,
                        "membersWithRole": {
                            "totalCount": 3,
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                            "nodes": [{"login": "public-person"}],
                        },
                    }
                }
            },
        )
    )
    read = await client.org_members("o")
    assert read.members is None
    assert read.gap is MembershipGap.NOT_MEMBER


@respx.mock
async def test_org_members_returns_the_set_for_a_member_viewer(
    client: GitHubClient,
) -> None:
    # Members can see each other, so a viewer inside the organisation gets the
    # complete list and it is safe to treat as authoritative.
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "organization": {
                        "viewerIsAMember": True,
                        "membersWithRole": {
                            "totalCount": 2,
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                            "nodes": [{"login": "Alice"}, {"login": "Bob"}],
                        },
                    }
                }
            },
        )
    )
    read = await client.org_members("o")
    assert read.members == frozenset({"alice", "bob"})
    assert read.gap is None


@respx.mock
async def test_org_members_empty_list_for_a_member_viewer_is_a_permission_gap(
    client: GitHubClient,
) -> None:
    # Seen with a fine-grained token: a member viewer, no errors, and no
    # members. The viewer is itself a member, so the list cannot be complete,
    # and trusting it would count every outsider association as external.
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "organization": {
                        "viewerIsAMember": True,
                        "membersWithRole": {
                            "totalCount": 0,
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                            "nodes": [],
                        },
                    }
                }
            },
        )
    )
    read = await client.org_members("o")
    assert read.members is None
    assert read.gap is MembershipGap.PERMISSION


@respx.mock
async def test_org_members_unreadable_organisation_is_unknown(
    client: GitHubClient,
) -> None:
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={"data": {"organization": None}, "errors": [{"message": "nope"}]},
        )
    )
    read = await client.org_members("o")
    assert read.members is None
    assert read.gap is MembershipGap.UNREADABLE


@respx.mock
async def test_org_members_missing_scope_is_a_permission_gap(
    client: GitHubClient, caplog: pytest.LogCaptureFixture
) -> None:
    # A classic token without read:org: HTTP 200, a null organisation and an
    # INSUFFICIENT_SCOPES error. The cause is named rather than folded into
    # "could not be read", and nothing warns: the terminal report says it once.
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {"organization": None},
                "errors": [
                    {
                        "type": "INSUFFICIENT_SCOPES",
                        "message": "Your token has not been granted the "
                        "required scopes to execute this query.",
                    }
                ],
            },
        )
    )
    with caplog.at_level(logging.INFO):
        read = await client.org_members("o")
    assert read.members is None
    assert read.gap is MembershipGap.PERMISSION
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert "organisation membership for o" in caplog.text


@respx.mock
async def test_org_members_forbidden_is_a_permission_gap(
    client: GitHubClient,
) -> None:
    respx.post(f"{API}/graphql").mock(return_value=httpx.Response(403))
    read = await client.org_members("o")
    assert read.members is None
    assert read.gap is MembershipGap.PERMISSION


@respx.mock
async def test_org_members_failed_later_page_discards_the_partial_set(
    client: GitHubClient,
) -> None:
    # A partial list is worse than none: every member missing from it reads as
    # an outsider, and nothing distinguishes an absent member from a real one.
    first = httpx.Response(
        200,
        json={
            "data": {
                "organization": {
                    "viewerIsAMember": True,
                    "membersWithRole": {
                        "totalCount": 200,
                        "pageInfo": {"hasNextPage": True, "endCursor": "cursor"},
                        "nodes": [{"login": "alice"}],
                    },
                }
            }
        },
    )
    route = respx.post(f"{API}/graphql")
    # 404 rather than 500: a server error is retried on the shared backoff
    # schedule, which is not what this test is about.
    route.side_effect = [first, httpx.Response(404)]
    read = await client.org_members("o")
    assert read.members is None
    assert read.gap is MembershipGap.UNREADABLE


@respx.mock
async def test_repo_graph_batch_pins_the_rate_limit_windows(
    client: GitHubClient,
) -> None:
    # The two window sizes are this category's rate-limit safeguard, not a
    # cosmetic cap: GitHub scores a query by the nodes it could return,
    # multiplied down each level of nesting, so the issue window multiplies by
    # the label window. At 100 x 20 a single 118-repository organisation costs
    # about half the hourly budget; at 25 x 5, about 4%. Nothing else in the
    # suite fails if they are widened, so the request payload is pinned here.
    route = respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": _graph_repo_node()}})
    )
    await client.repo_graph_batch("o", ["a"])

    query = json.loads(route.calls.last.request.content)["query"]
    assert "issues(states: OPEN, first: 25," in query
    assert "labels(first: 5)" in query


def test_https_endpoint_defaults_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GITHUB_API_URL", raising=False)
    assert _https_endpoint("GITHUB_API_URL", API) == API


def test_https_endpoint_accepts_https_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_API_URL", "https://ghe.example.com/api/v3")
    assert _https_endpoint("GITHUB_API_URL", API) == "https://ghe.example.com/api/v3"


def test_https_endpoint_rejects_insecure_override(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # A non-HTTPS override must not be honoured: the token would otherwise be
    # sent in plaintext. The built-in default is used and a warning is logged.
    monkeypatch.setenv("GITHUB_API_URL", "http://attacker.example.com")
    with caplog.at_level("WARNING"):
        assert _https_endpoint("GITHUB_API_URL", API) == API
    assert any("not an https" in r.message for r in caplog.records)


def test_https_endpoint_normalises_whitespace_and_trailing_slash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Surrounding whitespace and a trailing slash are copy/paste artefacts, not
    # a real override: they must be stripped before comparison and validation.
    monkeypatch.setenv("GITHUB_API_URL", f"  {API}/  ")
    assert _https_endpoint("GITHUB_API_URL", API) == API
    monkeypatch.setenv("GITHUB_API_URL", "  https://ghe.example.com/api/v3/  ")
    assert _https_endpoint("GITHUB_API_URL", API) == "https://ghe.example.com/api/v3"


@respx.mock
async def test_repo_graph_batch_field_error_marks_alias_unreadable(
    client: GitHubClient,
) -> None:
    # GitHub reports a field-level failure with HTTP 200: the alias stays a
    # populated dict, the failed field is null, and errors[].path names it.
    # Parsing that node would turn a read failure into a confident negative
    # ("never released"), which is the exact defect this PR exists to fix.
    node = _graph_repo_node(enabled=True)
    node["latestRelease"] = None
    node["releases"] = None
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {"r0": node},
                "errors": [
                    {"path": ["r0", "latestRelease"], "message": "Something failed"}
                ],
            },
        )
    )
    out = await client.repo_graph_batch("o", ["a"])
    # Unreadable, so the releases table counts it unknown rather than
    # listing it as never released.
    assert out["a"].unreadable is True
    assert out["a"].latest_release_at is None
    # The alias is failed wholesale: no field of it is trusted.
    assert out["a"].dependabot_alerts_enabled is None


@respx.mock
async def test_repo_graph_batch_field_error_does_not_taint_other_aliases(
    client: GitHubClient,
) -> None:
    # An error attributable to one alias must not degrade its neighbours;
    # over-reporting unknowns would hide real findings.
    bad = _graph_repo_node(enabled=True)
    bad["tags"] = None
    good = _graph_repo_node(
        enabled=True,
        tag_target={"__typename": "Commit", "committedDate": "2026-01-01T00:00:00Z"},
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {"r0": bad, "r1": good},
                "errors": [{"path": ["r0", "tags"], "message": "Something failed"}],
            },
        )
    )
    out = await client.repo_graph_batch("o", ["a", "b"])
    assert out["a"].unreadable is True
    assert out["b"].unreadable is False
    assert out["b"].latest_tag_at is not None


@respx.mock
async def test_repo_graph_batch_unattributable_error_marks_all_unreadable(
    client: GitHubClient,
) -> None:
    # An error carrying no usable path cannot be tied to a repository, so
    # nothing in the batch can be claimed as successfully read.
    node = _graph_repo_node(enabled=True)
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {"r0": node, "r1": node},
                "errors": [{"message": "Something went wrong"}],
            },
        )
    )
    out = await client.repo_graph_batch("o", ["a", "b"])
    assert [out["a"].unreadable, out["b"].unreadable] == [True, True]


@respx.mock
async def test_repo_graph_batch_resource_limit_is_a_splittable_batch_failure(
    client: GitHubClient,
) -> None:
    # Observed against lfreleng-actions with a 60-repository batch: HTTP 200,
    # the first aliases fully resolved, then 134 errors all reading "Resource
    # limits for this query exceeded" as GitHub ran out of execution budget
    # and nulled the remaining fields. Those nulls say nothing about the
    # repositories -- the same batch resolves in full when halved -- so
    # marking most of the batch unknown would understate the report for a
    # reason the collector can fix. It is a batch failure to split instead.
    node = _graph_repo_node(enabled=True)
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {"r0": node, "r1": node},
                "errors": [
                    {
                        "path": ["r1", "pullRequests", "nodes", 0, "commits"],
                        "message": "Resource limits for this query exceeded.",
                    }
                ],
            },
        )
    )
    with pytest.raises(GraphBatchError) as excinfo:
        await client.repo_graph_batch("o", ["a", "b"])
    assert excinfo.value.status == 200
    assert excinfo.value.splittable is True
    assert excinfo.value.reason == "resource limits exceeded"
    assert "--graph-batch" in str(excinfo.value)


@respx.mock
async def test_repo_graph_batch_single_repo_failure_does_not_advise_a_smaller_batch(
    client: GitHubClient,
) -> None:
    # By the time a size-shaped failure escapes the adaptive collector the
    # batch is one repository, so "use a smaller --graph-batch" would be advice
    # that cannot be followed. The message names what can be done instead.
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(
            200, json={"data": None, "errors": [{"message": "timedout"}]}
        )
    )
    with pytest.raises(GraphBatchError) as excinfo:
        await client.repo_graph_batch("o", ["a"])
    message = str(excinfo.value)
    assert "--graph-batch" not in message
    assert "retry later" in message
    assert "exclude the repository" in message


@respx.mock
@pytest.mark.parametrize(
    "error",
    [
        # The hourly point budget, as GitHub documents it.
        {"type": "RATE_LIMITED", "message": "API rate limit exceeded for user ID 1."},
        # The secondary (burst) limit, observed while the hourly budget still
        # read 5000/5000: a different type spelling and an extra code.
        {
            "type": "RATE_LIMIT",
            "code": "graphql_rate_limit",
            "message": "API rate limit already exceeded for user ID 1.",
        },
    ],
)
async def test_repo_graph_batch_rate_limit_is_not_splittable(
    client: GitHubClient, error: dict
) -> None:
    # Observed once a budget was spent: HTTP 200, ``data`` null, and a single
    # rate-limit error -- the same outer shape as a timed-out query. Halving
    # would burn one more request per level against a budget that will not
    # refill for a while, so the client must say "do not split" rather than
    # let the collector infer a size problem from the null data.
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": None, "errors": [error]})
    )
    with pytest.raises(GraphBatchError) as excinfo:
        await client.repo_graph_batch("o", ["a", "b"])
    assert excinfo.value.status == 200
    assert excinfo.value.splittable is False
    assert excinfo.value.reason == "rate limited"
    assert "rate limit" in str(excinfo.value)


@respx.mock
async def test_workflow_lookups_encode_the_file_name(client: GitHubClient) -> None:
    # A "#" or "?" left bare would end the URL path early and look up the
    # wrong resource; encoded, both the Actions and contents reads reach it.
    actions = respx.get(f"{API}/repos/o/r/actions/workflows/code%23ql%3F.yml").mock(
        return_value=httpx.Response(404, json={"message": "Not Found"})
    )
    contents = respx.get(f"{_CONTENTS}/.github/workflows/code%23ql%3F.yml").mock(
        return_value=httpx.Response(404)
    )
    respx.get(f"{_CONTENTS}/").mock(return_value=httpx.Response(200, json=[]))
    state = await client.workflow_state("o", "r", ".github/workflows/code#ql?.yml")
    assert state == "missing"
    assert actions.called and contents.called


# --------------------------------------------------------------------------- #
# CodeQL configuration cleanup (writes)
# --------------------------------------------------------------------------- #
_ANALYSES = f"{API}/repos/o/r/code-scanning/analyses"


@respx.mock
async def test_delete_codeql_analyses_walks_newest_first(client: GitHubClient) -> None:
    # Only a configuration's newest analysis is deletable at any moment, so
    # the ids must be deleted in the order given, each with confirm_delete
    # (the last in a set is refused without it).
    client.mutation_interval_seconds = 0
    routes = [
        respx.delete(f"{_ANALYSES}/{analysis_id}").mock(
            return_value=httpx.Response(
                200, json={"next_analysis_url": None, "confirm_delete_url": None}
            )
        )
        for analysis_id in (3, 2, 1)
    ]
    ok, note = await client.delete_codeql_analyses("o", "r", (3, 2, 1))
    assert (ok, note) == (True, "3 analyses deleted")
    assert [r.calls.last.request.url.params["confirm_delete"] for r in routes] == [
        "true"
    ] * 3
    order = [str(call.request.url).split("?")[0] for call in respx.calls]
    assert order == [f"{_ANALYSES}/{i}" for i in (3, 2, 1)]


@respx.mock
async def test_cleanup_mutations_are_paced_across_targets(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # GitHub asks for a second between mutating requests. The spacing is
    # client-wide, so it holds across targets: the last deletion of one
    # configuration and the first of the next, and a workflow re-enable after
    # them, are as far apart as two deletions within one configuration.
    clock = [100.0]
    sent: list[float] = []
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(loop, "time", lambda: clock[0])

    async def fake_sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    def record(request: httpx.Request) -> httpx.Response:
        sent.append(clock[0])
        return httpx.Response(204 if request.method == "PUT" else 200, json={})

    respx.delete(url__startswith=_ANALYSES).mock(side_effect=record)
    respx.put(url__startswith=f"{API}/repos/o/r/actions/workflows/").mock(
        side_effect=record
    )
    await client.delete_codeql_analyses("o", "r", (2, 1))
    await client.delete_codeql_analyses("o", "r", (4, 3))
    await client.enable_workflow("o", "r", ".github/workflows/codeql.yml")
    gaps = [later - earlier for earlier, later in zip(sent, sent[1:], strict=False)]
    assert len(sent) == 5
    assert all(gap >= client.mutation_interval_seconds for gap in gaps), gaps


@respx.mock
async def test_delete_codeql_analyses_skips_one_already_gone(
    client: GitHubClient,
) -> None:
    # A 404 is an analysis an interrupted run already removed, or the listing
    # lagging a deletion -- once reading it back confirms it: skip it, so a
    # re-run resumes rather than failing.
    client.mutation_interval_seconds = 0
    respx.delete(f"{_ANALYSES}/2").mock(return_value=httpx.Response(200, json={}))
    respx.delete(f"{_ANALYSES}/1").mock(
        return_value=httpx.Response(404, json={"message": "No analysis found"})
    )
    respx.get(f"{_ANALYSES}/1").mock(return_value=httpx.Response(404))
    assert await client.delete_codeql_analyses("o", "r", (2, 1)) == (
        True,
        "1 analysis deleted",
    )


@respx.mock
@pytest.mark.parametrize(
    ("read_back", "reason"),
    [
        (
            httpx.Response(200, json={"id": 1}),
            "delete refused (404) though the analysis still exists",
        ),
        (
            httpx.Response(403, headers={"x-ratelimit-remaining": "4999"}),
            "could not confirm the analysis was already gone",
        ),
    ],
    ids=["masked-permission", "unconfirmed"],
)
async def test_delete_codeql_analyses_fails_closed_on_an_unproven_404(
    client: GitHubClient, read_back: httpx.Response, reason: str
) -> None:
    # GitHub answers a token that may not delete with 404, so an unverified
    # 404 must not pass for "already gone": that would report a cleanup that
    # never happened, with the configuration still in place.
    client.mutation_interval_seconds = 0
    respx.delete(f"{_ANALYSES}/1").mock(
        return_value=httpx.Response(404, json={"message": "Not Found"})
    )
    respx.get(f"{_ANALYSES}/1").mock(return_value=read_back)
    never = respx.delete(f"{_ANALYSES}/0")
    ok, note = await client.delete_codeql_analyses("o", "r", (1, 0))
    assert ok is False
    assert note.startswith(f"stopped after 0 of 2: {reason}")
    assert not never.called


@respx.mock
async def test_delete_codeql_analyses_stops_on_failure(client: GitHubClient) -> None:
    client.mutation_interval_seconds = 0
    respx.delete(f"{_ANALYSES}/3").mock(return_value=httpx.Response(200, json={}))
    respx.delete(f"{_ANALYSES}/2").mock(
        return_value=httpx.Response(
            400,
            json={"message": "Analysis specified is not deletable."},
            headers={"x-ratelimit-remaining": "4999"},
        )
    )
    never = respx.delete(f"{_ANALYSES}/1")
    ok, note = await client.delete_codeql_analyses("o", "r", (3, 2, 1))
    assert ok is False
    assert note.startswith("stopped after 1 of 3: 400")
    assert not never.called


@respx.mock
@pytest.mark.parametrize(("status", "ok"), [(204, True), (403, False)])
async def test_enable_workflow(client: GitHubClient, status: int, ok: bool) -> None:
    route = respx.put(f"{API}/repos/o/r/actions/workflows/codeql.yml/enable").mock(
        return_value=httpx.Response(status, headers={"x-ratelimit-remaining": "4999"})
    )
    result, _note = await client.enable_workflow(
        "o", "r", ".github/workflows/codeql.yml"
    )
    assert route.called
    assert result is ok


@respx.mock
async def test_codeql_alert_holders_lists_each_alerts_categories(
    client: GitHubClient,
) -> None:
    # One entry per open alert on the branch: the categories still reporting
    # it there, which the cleanup judges its whole deletion set against.
    stale, live = "/language:python", ".github/workflows/codeql.yml:analyze"
    listing = respx.get(f"{API}/repos/o/r/code-scanning/alerts").mock(
        return_value=httpx.Response(200, json=[{"number": 1}, {"number": 2}])
    )
    respx.get(f"{API}/repos/o/r/code-scanning/alerts/1/instances").mock(
        return_value=httpx.Response(200, json=[{"category": stale, "state": "open"}])
    )
    respx.get(f"{API}/repos/o/r/code-scanning/alerts/2/instances").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"category": stale, "state": "open"},
                {"category": live, "state": "open"},
            ],
        )
    )
    assert await client.codeql_alert_holders("o", "r", "main") == [
        frozenset({stale}),
        frozenset({stale, live}),
    ]
    # The listing is filtered to the branch, so alerts elsewhere cost nothing.
    assert listing.calls.last.request.url.params["ref"] == "refs/heads/main"


@respx.mock
async def test_codeql_alert_holders_unreadable_is_none(
    client: GitHubClient,
) -> None:
    # An unknown answer must stop a deletion, never permit one.
    respx.get(f"{API}/repos/o/r/code-scanning/alerts").mock(
        return_value=httpx.Response(403, headers={"x-ratelimit-remaining": "4999"})
    )
    assert await client.codeql_alert_holders("o", "r", "main") is None


@respx.mock
async def test_codeql_alert_holders_fails_closed_on_an_unknown_category(
    client: GitHubClient,
) -> None:
    # An instance with no category could be the configuration keeping the
    # alert open; dropping it would shrink the holder set and let a cleanup
    # close the alert, so the whole answer is unreadable instead.
    respx.get(f"{API}/repos/o/r/code-scanning/alerts").mock(
        return_value=httpx.Response(200, json=[{"number": 1}])
    )
    respx.get(f"{API}/repos/o/r/code-scanning/alerts/1/instances").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"category": "/language:python", "state": "open"},
                {"category": None, "state": "open"},
            ],
        )
    )
    assert await client.codeql_alert_holders("o", "r", "main") is None


@respx.mock
async def test_codeql_alert_holders_ignore_fixed_instances(
    client: GitHubClient,
) -> None:
    # Only an open instance keeps an alert open. Counting a configuration
    # whose instance is already fixed would make a sole open holder look
    # shared, and let a cleanup delete it and close the alert.
    respx.get(f"{API}/repos/o/r/code-scanning/alerts").mock(
        return_value=httpx.Response(200, json=[{"number": 1}])
    )
    respx.get(f"{API}/repos/o/r/code-scanning/alerts/1/instances").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"category": "A", "state": "open"},
                {"category": "B", "state": "fixed"},
            ],
        )
    )
    assert await client.codeql_alert_holders("o", "r", "main") == [frozenset({"A"})]


@respx.mock
@pytest.mark.parametrize("state", [None, "dismissed", 7])
async def test_codeql_alert_holders_fail_closed_on_an_unknown_state(
    client: GitHubClient, state: object
) -> None:
    respx.get(f"{API}/repos/o/r/code-scanning/alerts").mock(
        return_value=httpx.Response(200, json=[{"number": 1}])
    )
    respx.get(f"{API}/repos/o/r/code-scanning/alerts/1/instances").mock(
        return_value=httpx.Response(200, json=[{"category": "A", "state": state}])
    )
    assert await client.codeql_alert_holders("o", "r", "main") is None


@respx.mock
async def test_enable_workflow_encodes_the_file_name(client: GitHubClient) -> None:
    # The re-enable must reach the same workflow the read identified, even
    # when its file name holds a character a URL would otherwise misread.
    route = respx.put(
        f"{API}/repos/o/r/actions/workflows/code%23ql%3F.yml/enable"
    ).mock(return_value=httpx.Response(204))
    ok, _note = await client.enable_workflow("o", "r", ".github/workflows/code#ql?.yml")
    assert ok is True
    assert route.called


@respx.mock
async def test_mutation_spacing_counts_from_the_last_retry(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The transport retries a 5xx itself, after a backoff. The next mutation
    # must be spaced from that late retry, not from the first attempt.
    clock = [100.0]
    sent: list[float] = []
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(loop, "time", lambda: clock[0])

    async def fake_sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(transport_mod.asyncio, "sleep", fake_sleep)
    responses = iter(
        [
            httpx.Response(502, headers={"x-ratelimit-remaining": "4999"}),
            httpx.Response(200, json={}),
            httpx.Response(200, json={}),
        ]
    )

    def record(request: httpx.Request) -> httpx.Response:
        sent.append(clock[0])
        return next(responses)

    respx.delete(url__startswith=_ANALYSES).mock(side_effect=record)
    assert (await client.delete_codeql_analyses("o", "r", (2,)))[0] is True
    assert (await client.delete_codeql_analyses("o", "r", (1,)))[0] is True
    # sent[1] is the successful retry; the next delete waits from it.
    assert len(sent) == 3
    assert sent[2] - sent[1] >= client.mutation_interval_seconds


# --------------------------------------------------------------------------- #
# Request accounting and the external semaphore
# --------------------------------------------------------------------------- #
def _rate_headers(resource: str, used: int, reset: int = 1_700_000_000) -> dict:
    return {
        "x-ratelimit-resource": resource,
        "x-ratelimit-used": str(used),
        "x-ratelimit-remaining": str(5000 - used),
        "x-ratelimit-reset": str(reset),
    }


@respx.mock
async def test_stats_count_requests_bytes_retries_and_points(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(transport_mod.asyncio, "sleep", _no_sleep)
    respx.get(f"{API}/repos/o/a").mock(
        return_value=httpx.Response(
            200, content=b"x" * 100, headers=_rate_headers("core", 10)
        )
    )
    respx.get(f"{API}/repos/o/b").mock(
        side_effect=[
            httpx.ReadTimeout("slow"),
            httpx.Response(502, headers=_rate_headers("core", 11)),
            httpx.Response(200, content=b"y" * 50, headers=_rate_headers("core", 13)),
        ]
    )
    respx.post(f"{API}/graphql").mock(
        side_effect=[
            httpx.Response(200, content=b"{}", headers=_rate_headers("graphql", 5)),
            httpx.Response(200, content=b"{}", headers=_rate_headers("graphql", 9)),
        ]
    )
    respx.get(f"{SCORECARD}/projects/github.com/o/a").mock(
        return_value=httpx.Response(200, content=b'{"score": 7.0}')
    )
    for path in ("repos/o/a", "repos/o/b"):
        (await client._request("GET", f"{API}/{path}")).raise_for_status()
    for _ in range(2):
        await client._request("POST", f"{API}/graphql", json={"query": "q"})
    await client.scorecard_score("o", "a")

    stats = client.stats
    # Seven attempts left the client; the read timeout was one of them and
    # produced no response, so it counts as a request but not as a status.
    assert stats.requests == 7
    assert stats.responses == 6
    assert dict(stats.by_status) == {200: 5, 502: 1}
    assert stats.transport_retries == 1
    assert stats.degraded_retries == 1
    assert stats.retries == 2
    assert stats.bytes_received == 100 + 50 + 2 + 2 + len(b'{"score": 7.0}')
    # The Scorecard endpoint sends no rate-limit headers, so it has no entry.
    assert dict(stats.points) == {"core": 3, "graphql": 4}


@respx.mock
async def test_stats_count_attempts_that_were_never_answered(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An external read whose every attempt fails at the transport degrades to
    # a synthetic 503 that GitHub never sent. The attempts were still made,
    # so they are requests; the synthetic answer is not a response received.
    monkeypatch.setattr(transport_mod.asyncio, "sleep", _no_sleep)
    respx.get(f"{SCORECARD}/projects/github.com/o/a").mock(
        side_effect=httpx.ConnectError("unreachable")
    )
    status, score = await client.scorecard_score("o", "a")
    assert (status, score) == (503, None)
    stats = client.stats
    assert stats.requests == API_MAX_RETRIES + 1
    assert stats.responses == 0
    assert stats.transport_retries == API_MAX_RETRIES
    assert dict(stats.points) == {}


@respx.mock
async def test_stats_sum_points_across_a_resource_s_buckets(
    client: GitHubClient,
) -> None:
    # GitHub meters one token across more than one bucket per resource, each
    # with its own reset time and counter, and answers alike requests from
    # either. The spread is taken per bucket and summed: 4000 -> 4003 in one
    # and 2 -> 5 in the other is six points, not an "unknown" window reset.
    # The readings arrive out of order within a bucket, as concurrent
    # requests can, so the spread must not assume ascending arrival.
    respx.get(f"{API}/repos/o/a").mock(
        side_effect=[
            httpx.Response(200, headers=_rate_headers("core", 4001, reset=100)),
            httpx.Response(200, headers=_rate_headers("core", 2, reset=200)),
            httpx.Response(200, headers=_rate_headers("core", 4003, reset=100)),
            httpx.Response(200, headers=_rate_headers("core", 4000, reset=100)),
            httpx.Response(200, headers=_rate_headers("core", 5, reset=200)),
        ]
    )
    for _ in range(5):
        await client._request("GET", f"{API}/repos/o/a")
    assert dict(client.stats.points) == {"core": 6}


@pytest.mark.parametrize(
    ("first_answer", "kind"),
    [
        (httpx.ReadTimeout("slow"), "transport"),
        (httpx.Response(502), "degraded"),
    ],
    ids=["transport", "degraded"],
)
@respx.mock
async def test_stats_do_not_count_a_retry_cancelled_during_backoff(
    first_answer: httpx.Response | Exception, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A sibling prefetch batch aborting the run cancels requests that are
    # sleeping out their backoff. The retry they were waiting to make was
    # never issued, so it is not a retry -- nor a request. Only the one
    # attempt that was made is counted.
    parked = asyncio.Event()

    async def sleep_forever(_delay: float) -> None:
        parked.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(transport_mod.asyncio, "sleep", sleep_forever)
    route = respx.get(f"{API}/repos/o/a").mock(side_effect=[first_answer])
    async with GitHubClient("test-token", concurrency=4) as client:
        task = asyncio.create_task(client._request("GET", f"{API}/repos/o/a"))
        await parked.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        stats = client.stats
    assert route.call_count == 1
    assert stats.requests == 1
    assert stats.retries == 0
    assert getattr(stats, f"{kind}_retries") == 0


@pytest.mark.parametrize(
    ("first_answer", "kind"),
    [
        (httpx.ReadTimeout("slow"), "transport"),
        (httpx.Response(502), "degraded"),
    ],
    ids=["transport", "degraded"],
)
@respx.mock
async def test_stats_do_not_count_a_retry_cancelled_awaiting_a_slot(
    first_answer: httpx.Response | Exception, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The same, one step later: the backoff has elapsed but the only semaphore
    # slot is held, and the cancellation lands while the retry waits for it.
    # The backoff stub is what hands the slot to another request, so the retry
    # is deterministically queued behind it when the cancellation arrives.
    occupied = asyncio.Event()
    release = asyncio.Event()
    holder: asyncio.Task[httpx.Response] | None = None

    async def hold_slot(_request: httpx.Request) -> httpx.Response:
        occupied.set()
        await release.wait()
        return httpx.Response(200)

    respx.get(f"{API}/repos/o/hold").mock(side_effect=hold_slot)
    route = respx.get(f"{API}/repos/o/a").mock(side_effect=[first_answer])
    # The patch below replaces the module-wide ``asyncio.sleep``; the test's
    # own yields must keep using the real one.
    yield_to_loop = asyncio.sleep
    async with GitHubClient("test-token", concurrency=1) as client:

        async def take_slot_during_backoff(_delay: float) -> None:
            nonlocal holder
            holder = asyncio.create_task(client._request("GET", f"{API}/repos/o/hold"))
            await occupied.wait()

        monkeypatch.setattr(transport_mod.asyncio, "sleep", take_slot_during_backoff)
        failing = asyncio.create_task(client._request("GET", f"{API}/repos/o/a"))
        await occupied.wait()
        for _ in range(3):  # let the retry reach the semaphore and block there
            await yield_to_loop(0)
        failing.cancel()
        with pytest.raises(asyncio.CancelledError):
            await failing
        release.set()
        assert holder is not None
        await holder
        stats = client.stats
    assert route.call_count == 1
    # Two requests were issued: the failed attempt and the slot-holder. The
    # retry that was waiting for the slot was never issued, so it is not a
    # retry and not a request.
    assert stats.requests == 2
    assert stats.retries == 0
    assert getattr(stats, f"{kind}_retries") == 0


def test_stats_summary_reads_as_one_line() -> None:
    from github_security_report.client import RequestStats

    stats = RequestStats(
        requests=1402,
        by_status={200: 1390, 304: 12},
        transport_retries=0,
        degraded_retries=0,
        bytes_received=int(41.3 * 1024 * 1024),
        points={"graphql": 64, "core": 822},
        elapsed=102.5,
        rest_requests=1384,
        graphql_requests=18,
        rate_limit_events=1,
        rate_limit_wait_seconds=41.0,
    )
    assert stats.not_modified == 12
    assert stats.summary() == (
        "1402 requests (REST 1384, GraphQL 18; 0 retries; 12 not modified), "
        "822 core points, 64 graphql points, 1 rate-limit backoffs (41 s), "
        "41.3 MiB received, 102.5 s"
    )


def test_stats_summary_names_external_requests_only_when_made() -> None:
    from github_security_report.client import RequestStats

    stats = RequestStats(requests=3, rest_requests=1, external_requests=2)
    assert stats.summary().startswith("3 requests (REST 1, GraphQL 0, external 2;")


def test_stats_low_budget_names_a_resource_under_a_tenth_of_its_limit() -> None:
    from github_security_report.client import RequestStats

    stats = RequestStats(
        remaining={"core": 212, "graphql": 4000, "search": 1},
        limits={"core": 5000, "graphql": 5000},
    )
    # ``search`` reported no limit, so it cannot be judged and is left out.
    assert stats.low_budget() == {"core": 212}


class _FakeClock:
    """A monotonic clock that the stand-in for ``asyncio.sleep`` advances.

    Patched over the transport's ``time`` module, so the seconds a backoff
    reports waiting are the seconds the test let it sleep, in no real time.
    """

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, delay: float) -> None:
        self.now += delay


class _RecordingSink:
    """A sink that keeps every event, in order, for the assertions below."""

    def __init__(self) -> None:
        self.events: list[tuple[object, ...]] = []

    def on_request(self, kind: str, in_flight: int) -> None:
        self.events.append(("request", kind, in_flight))

    def on_response(self, kind: str, status: int | None, in_flight: int) -> None:
        self.events.append(("response", kind, status, in_flight))

    def on_rate_limited(self, delay: float, resource: str | None) -> None:
        self.events.append(("rate_limited", delay, resource))

    def on_rate_limit_cleared(self) -> None:
        self.events.append(("cleared",))


@respx.mock
async def test_sink_hears_each_request_with_its_kind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(transport_mod.asyncio, "sleep", _no_sleep)
    respx.get(f"{API}/repos/o/a").mock(
        return_value=httpx.Response(304, headers=_rate_headers("core", 10))
    )
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={}, headers=_rate_headers("graphql", 5))
    )
    respx.get(f"{SCORECARD}/projects/github.com/o/a").mock(
        side_effect=httpx.ConnectError("unreachable")
    )
    sink = _RecordingSink()
    async with GitHubClient("t", progress=sink) as client:
        await client._request("GET", f"{API}/repos/o/a")
        await client._request("POST", f"{API}/graphql", json={"query": "q"})
        await client.scorecard_score("o", "a")
        stats = client.stats
    assert sink.events[:4] == [
        ("request", "rest", 1),
        ("response", "rest", 304, 0),
        ("request", "graphql", 1),
        ("response", "graphql", 200, 0),
    ]
    # Every external attempt failed at the transport: issued, never answered.
    assert sink.events[4:6] == [
        ("request", "external", 1),
        ("response", "external", None, 0),
    ]
    assert len(sink.events) == 4 + 2 * (API_MAX_RETRIES + 1)
    assert (stats.rest_requests, stats.graphql_requests, stats.external_requests) == (
        1,
        1,
        API_MAX_RETRIES + 1,
    )
    assert stats.not_modified == 1
    assert dict(stats.remaining) == {"core": 4990, "graphql": 4995}


@respx.mock
async def test_sink_sees_the_in_flight_count_rise_and_fall() -> None:
    release = asyncio.Event()

    async def hold(_request: httpx.Request) -> httpx.Response:
        await release.wait()
        return httpx.Response(200)

    respx.get(url__startswith=f"{API}/repos/o/").mock(side_effect=hold)
    sink = _RecordingSink()
    async with GitHubClient("t", concurrency=4, progress=sink) as client:
        tasks = [
            asyncio.create_task(client._request("GET", f"{API}/repos/o/{n}"))
            for n in range(3)
        ]
        for _ in range(3):
            await asyncio.sleep(0)
        assert [e[2] for e in sink.events if e[0] == "request"] == [1, 2, 3]
        release.set()
        await asyncio.gather(*tasks)
    landed = [int(e[3]) for e in sink.events if e[0] == "response"]  # type: ignore[call-overload]
    assert sorted(landed) == [0, 1, 2]


@respx.mock
async def test_sink_hears_a_rate_limit_backoff_and_its_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _FakeClock()
    monkeypatch.setattr(transport_mod, "time", clock)
    monkeypatch.setattr(transport_mod.asyncio, "sleep", clock.sleep)
    respx.get(f"{API}/repos/o/a").mock(
        side_effect=[
            httpx.Response(
                403,
                headers={"retry-after": "7", "x-ratelimit-resource": "core"},
            ),
            httpx.Response(502),
            httpx.Response(200),
        ]
    )
    sink = _RecordingSink()
    async with GitHubClient("t", progress=sink) as client:
        resp = await client._request("GET", f"{API}/repos/o/a")
        stats = client.stats
    assert resp.status_code == 200
    events = [e for e in sink.events if e[0] in ("rate_limited", "cleared")]
    # The 5xx retry is a backoff too, but not a rate limit: it is not reported.
    assert events == [("rate_limited", 7.0, "core"), ("cleared",)]
    assert stats.rate_limit_events == 1
    assert stats.rate_limit_wait_seconds == 7.0
    assert stats.degraded_retries == 2


@respx.mock
async def test_rate_limit_cleared_even_when_cancelled_mid_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parked = asyncio.Event()
    clock = _FakeClock()

    async def sleep_forever(_delay: float) -> None:
        clock.now += 2.5  # how long the wait got before it was cut short
        parked.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(transport_mod, "time", clock)
    monkeypatch.setattr(transport_mod.asyncio, "sleep", sleep_forever)
    respx.get(f"{API}/repos/o/a").mock(
        side_effect=[httpx.Response(429, headers={"retry-after": "60"})]
    )
    sink = _RecordingSink()
    async with GitHubClient("t", progress=sink) as client:
        task = asyncio.create_task(client._request("GET", f"{API}/repos/o/a"))
        await parked.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        stats = client.stats
    assert sink.events[-2:] == [("rate_limited", 60.0, None), ("cleared",)]
    # The backoff happened, but the seconds charged are the ones it waited,
    # not the sixty it was told to wait.
    assert stats.rate_limit_events == 1
    assert stats.rate_limit_wait_seconds == 2.5


@respx.mock
async def test_external_429_is_retried_without_blaming_github(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A third-party API pushing back is retried on the shared schedule, but
    # it is not GitHub rate limiting the run: the GitHub backoff counters and
    # the sink's rate-limit events stay silent about it.
    monkeypatch.setattr(transport_mod.asyncio, "sleep", _no_sleep)
    respx.get(url__startswith=f"{SCORECARD}/projects/").mock(
        side_effect=[
            httpx.Response(429, headers={"retry-after": "30"}),
            httpx.Response(404),
        ]
    )
    sink = _RecordingSink()
    async with GitHubClient("t", progress=sink) as client:
        status, score = await client.scorecard_score("o", "a")
        stats = client.stats
    assert (status, score) == (404, None)
    assert stats.degraded_retries == 1
    assert stats.rate_limit_events == 0
    assert stats.rate_limit_wait_seconds == 0.0
    assert [e[0] for e in sink.events] == ["request", "response", "request", "response"]
    assert {e[1] for e in sink.events} == {"external"}


@respx.mock
async def test_external_reads_do_not_hold_github_slots() -> None:
    # A slow third-party endpoint must not delay a GitHub request, even when
    # the GitHub semaphore has a single slot.
    release = asyncio.Event()

    async def slow_scorecard(request: httpx.Request) -> httpx.Response:
        await release.wait()
        return httpx.Response(404)

    respx.get(url__startswith=f"{SCORECARD}/projects/").mock(side_effect=slow_scorecard)
    respx.get(f"{API}/repos/o/a").mock(return_value=httpx.Response(200, json={}))
    async with GitHubClient("t", concurrency=1) as client:
        external = asyncio.ensure_future(client.scorecard_score("o", "a"))
        await asyncio.sleep(0)
        try:
            resp = await asyncio.wait_for(
                client._request("GET", f"{API}/repos/o/a"), timeout=1
            )
            assert resp.status_code == 200
        finally:
            release.set()
            await external


@respx.mock
async def test_repo_graph_batch_parses_issue_assignees(client: GitHubClient) -> None:
    # Lower-cased at the boundary, as for pull requests, so the Issues: Assigned
    # to Me comparison never has to care which casing GitHub returned; an issue
    # without the connection reads as nobody assigned.
    node = _graph_repo_node()
    assigned = _issue_node(1, "Assigned")
    assigned["assignees"] = {"nodes": [{"login": "Alice"}, None, {"login": "BOB"}]}
    node["issues"] = {"totalCount": 2, "nodes": [assigned, _issue_node(2, "Bare")]}
    respx.post(f"{API}/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"r0": node}})
    )
    out = await client.repo_graph_batch("o", ["a"])
    first, second = out["a"].issues
    assert first.assignees == ("alice", "bob")
    assert second.assignees == ()


@respx.mock
async def test_issue_window_requests_assignees(client: GitHubClient) -> None:
    captured: list[str] = []

    def _capture(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content)["query"])
        return httpx.Response(200, json={"data": {"r0": _graph_repo_node()}})

    respx.post(f"{API}/graphql").mock(side_effect=_capture)
    await client.repo_graph_batch("o", ["a"])
    query = captured[0]
    issues_block = query[
        query.index("issues(states: OPEN") : query.index("pullRequests(")
    ]
    assert f"assignees(first: {queries._ASSIGNEE_WINDOW})" in issues_block


# --------------------------------------------------------------------------- #
# A 200 whose body is not the JSON the read expects
# --------------------------------------------------------------------------- #
# A proxy or captive-portal page, or a truncated body, can arrive under a 200.
# Each read must degrade to its own unreadable result rather than raise, and
# never to the "disabled", "absent", "empty" or "clean" result.

_HTML = b"<html>502 Bad Gateway</html>"
# The status a read reports for a malformed 200: "invalid response".
_MALFORMED = 502


def _html() -> httpx.Response:
    return httpx.Response(200, content=_HTML, headers={"content-type": "text/html"})


@respx.mock
async def test_malformed_body_is_logged_without_the_body(
    client: GitHubClient, caplog: pytest.LogCaptureFixture
) -> None:
    respx.get(f"{API}/repos/o/r").mock(return_value=_html())
    with caplog.at_level(logging.WARNING):
        assert await client.get_repo("o", "r") is None
    [record] = caplog.records
    message = record.getMessage()
    assert "GET" in message and f"{API}/repos/o/r" in message
    assert "text/html" in message and f"{len(_HTML)} bytes" in message
    assert "Bad Gateway" not in message


@pytest.mark.parametrize(
    "body",
    [_HTML, json.dumps(["a", "list"]).encode()],
)
@respx.mock
async def test_malformed_graphql_body_reads_as_no_data(
    client: GitHubClient, body: bytes
) -> None:
    respx.post(f"{API}/graphql").mock(return_value=httpx.Response(200, content=body))
    result = await client._graphql("query { viewer { login } }")
    assert (result.status, result.data, result.errors) == (200, None, [])


@respx.mock
async def test_malformed_first_page_is_not_a_read(client: GitHubClient) -> None:
    respx.get(url__startswith=f"{API}/orgs/o/repos").mock(return_value=_html())
    status, repos = await client.list_org_repos("o")
    assert (status, repos) == (_MALFORMED, [])


@respx.mock
async def test_malformed_later_page_keeps_items_under_502(
    client: GitHubClient,
) -> None:
    respx.get(url__regex=r"repos/o/r/dependabot/alerts\?(?!.*page=2)").mock(
        return_value=httpx.Response(
            200,
            json=[{"number": 1}],
            headers={"link": f'<{API}/repos/o/r/dependabot/alerts?page=2>; rel="next"'},
        )
    )
    respx.get(f"{API}/repos/o/r/dependabot/alerts?page=2").mock(return_value=_html())
    status, alerts = await client.repo_dependabot_alerts("o", "r")
    assert status == _MALFORMED
    assert [a["number"] for a in alerts] == [1]


@respx.mock
async def test_bare_array_alert_list_answered_with_object_is_not_empty(
    client: GitHubClient,
) -> None:
    respx.get(url__startswith=f"{API}/repos/o/r/code-scanning/alerts").mock(
        return_value=httpx.Response(200, json={"message": "not a list"})
    )
    status, alerts = await client.repo_code_scanning_alerts("o", "r")
    assert (status, alerts) == (_MALFORMED, [])


@respx.mock
async def test_envelope_without_its_key_is_still_an_empty_page(
    client: GitHubClient,
) -> None:
    respx.get(url__startswith=f"{API}/repos/o/r/actions/runs").mock(
        return_value=httpx.Response(200, json={"total_count": 0})
    )
    listing = await client.workflow_runs("o", "r", default_branch="main")
    assert (listing.status, listing.records) == (200, ())


@pytest.mark.parametrize("body", [_HTML, json.dumps({"not": "a list"}).encode()])
@respx.mock
async def test_malformed_analyses_page_is_not_tools_absent(
    client: GitHubClient, body: bytes
) -> None:
    respx.get(url__startswith=f"{API}/repos/o/r/code-scanning/analyses").mock(
        return_value=httpx.Response(200, content=body)
    )
    page = await client.analyses_page("o", "r")
    assert (page.status, page.analyses, page.complete) == (_MALFORMED, (), False)
    assert await client.code_scanning_tools("o", "r") == (_MALFORMED, set())


@pytest.mark.parametrize("body", [_HTML, json.dumps({"not": "a list"}).encode()])
@respx.mock
async def test_malformed_analyses_tool_probe(client: GitHubClient, body: bytes) -> None:
    respx.get(url__startswith=f"{API}/repos/o/r/code-scanning/analyses").mock(
        return_value=httpx.Response(200, content=body)
    )
    assert await client._analyses_tool_probe("o", "r", "CodeQL") == (
        _MALFORMED,
        False,
    )


@pytest.mark.parametrize("body", [_HTML, json.dumps({"not": "a list"}).encode()])
@respx.mock
async def test_malformed_probe_after_full_page_is_not_tool_absent(
    client: GitHubClient, body: bytes
) -> None:
    # A full page omits zizmor, and its probe answers with a malformed body:
    # the omitted tool is unknown, not "not enabled".
    def _side(request: httpx.Request) -> httpx.Response:
        tool = request.url.params.get("tool_name")
        if tool is None:
            return httpx.Response(200, json=[_tool_analysis("CodeQL")] * 100)
        if tool == "zizmor":
            return httpx.Response(200, content=body)
        return httpx.Response(200, json=[])

    respx.get(url__startswith=f"{API}/repos/o/r/code-scanning/analyses").mock(
        side_effect=_side
    )
    status, tools = await client.code_scanning_tools("o", "r")
    assert status == _MALFORMED
    assert tools == {"CodeQL"}


@respx.mock
async def test_http_502_probe_after_full_page_keeps_the_page_status(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Unlike a malformed 200, an HTTP 502 probe is an ordinary probe failure:
    # it leaves its tool undetected and keeps the page's 200, so the tools the
    # page did detect still count.
    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _no_sleep
    )

    def _side(request: httpx.Request) -> httpx.Response:
        tool = request.url.params.get("tool_name")
        if tool is None:
            return httpx.Response(200, json=[_tool_analysis("CodeQL")] * 100)
        if tool == "zizmor":
            return httpx.Response(502)
        return httpx.Response(200, json=[])

    respx.get(url__startswith=f"{API}/repos/o/r/code-scanning/analyses").mock(
        side_effect=_side
    )
    assert await client.code_scanning_tools("o", "r") == (200, {"CodeQL"})


@respx.mock
async def test_failed_probe_names_its_tool_unread(
    client: GitHubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A probe that fails leaves its tool out of the result, as before, and
    # says so, so a caller can tell an unread tool from an absent one. A
    # probe answering 200 settles its tool whether or not it was found.
    monkeypatch.setattr(
        "github_security_report.client.transport.asyncio.sleep", _no_sleep
    )

    def _side(request: httpx.Request) -> httpx.Response:
        tool = request.url.params.get("tool_name")
        if tool is None:
            return httpx.Response(200, json=[_tool_analysis("CodeQL")] * 100)
        if tool == "fuzz":
            return httpx.Response(503)
        if tool == "zizmor":
            return httpx.Response(403)
        return httpx.Response(200, json=[])

    respx.get(url__startswith=f"{API}/repos/o/r/code-scanning/analyses").mock(
        side_effect=_side
    )
    reads = await client.code_scanning_tool_reads("o", "r")
    assert (reads.status, reads.found) == (200, {"CodeQL"})
    assert reads.unread == {"fuzz", "zizmor"}


@respx.mock
async def test_malformed_probe_keeps_the_tools_the_page_settled(
    client: GitHubClient,
) -> None:
    # A full page shows CodeQL and the fuzz probe answers with a malformed
    # body: fuzz alone is unread, and the page's 200 still stands for CodeQL.
    def _side(request: httpx.Request) -> httpx.Response:
        tool = request.url.params.get("tool_name")
        if tool is None:
            return httpx.Response(200, json=[_tool_analysis("CodeQL")] * 100)
        if tool == "fuzz":
            return _html()
        return httpx.Response(200, json=[])

    respx.get(url__startswith=f"{API}/repos/o/r/code-scanning/analyses").mock(
        side_effect=_side
    )
    reads = await client.code_scanning_tool_reads("o", "r")
    assert (reads.status, reads.found) == (200, {"CodeQL"})
    assert reads.unread == reads.malformed == {"fuzz"}


@respx.mock
async def test_malformed_ruleset_detail_is_skipped(client: GitHubClient) -> None:
    respx.get(url__regex=r"orgs/o/rulesets($|\?)").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"enforcement": "active", "target": "branch"},  # no id
                {"id": 1, "enforcement": "active", "target": "branch"},
                {"id": 2, "enforcement": "active", "target": "branch"},
            ],
        )
    )
    respx.get(f"{API}/orgs/o/rulesets/1").mock(return_value=_html())
    respx.get(f"{API}/orgs/o/rulesets/2").mock(
        return_value=httpx.Response(200, json={"id": 2, "rules": []})
    )
    status, details = await client.org_workflow_rulesets("o")
    assert status == 200
    assert [d["id"] for d in details] == [2]


@pytest.mark.parametrize("body", [_HTML, json.dumps([1, 2]).encode()])
@respx.mock
async def test_malformed_scorecard(client: GitHubClient, body: bytes) -> None:
    respx.get(url__startswith=SCORECARD).mock(
        return_value=httpx.Response(200, content=body)
    )
    assert await client.scorecard_score("o", "r") == (_MALFORMED, None)


@pytest.mark.parametrize("body", [_HTML, json.dumps({"type": "x"}).encode()])
@respx.mock
async def test_malformed_branch_rules(client: GitHubClient, body: bytes) -> None:
    respx.get(f"{API}/repos/o/r/rules/branches/main").mock(
        return_value=httpx.Response(200, content=body)
    )
    assert await client.repo_branch_rules("o", "r", "main") == (_MALFORMED, [])


@pytest.mark.parametrize(
    "body",
    [_HTML, json.dumps([]).encode(), json.dumps({"name": "r"}).encode()],
)
@respx.mock
async def test_malformed_get_repo(client: GitHubClient, body: bytes) -> None:
    respx.get(f"{API}/repos/o/r").mock(return_value=httpx.Response(200, content=body))
    assert await client.get_repo("o", "r") is None


@respx.mock
async def test_listing_entry_without_identity_marks_listing_incomplete(
    client: GitHubClient,
) -> None:
    respx.get(url__startswith=f"{API}/orgs/o/repos").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"name": "live", "full_name": "o/live", "html_url": "u", "size": 1},
                {"name": "broken", "size": 1},
                "not an object",
            ],
        )
    )
    status, repos = await client.list_org_repos("o")
    assert status == _MALFORMED
    assert [r.name for r in repos] == ["live"]


@pytest.mark.parametrize("entry", [{}, {"name": "broken"}, {"disabled": True}])
@respx.mock
async def test_listing_entry_without_identity_or_size_marks_listing_incomplete(
    client: GitHubClient, entry: dict
) -> None:
    # Without a size the entry would pass for an empty repository; its
    # identity is checked first so it is not dropped as one.
    respx.get(url__startswith=f"{API}/orgs/o/repos").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"name": "live", "full_name": "o/live", "html_url": "u", "size": 1},
                entry,
            ],
        )
    )
    status, repos = await client.list_org_repos("o")
    assert status == _MALFORMED
    assert [r.name for r in repos] == ["live"]


_NONE_READS: list[
    tuple[str, str, Callable[[GitHubClient], Coroutine[Any, Any, object]]]
] = [
    (
        "automated_security_fixes",
        f"{API}/repos/o/r/automated-security-fixes",
        lambda c: c.automated_security_fixes("o", "r"),
    ),
    (
        "private_vulnerability_reporting",
        f"{API}/repos/o/r/private-vulnerability-reporting",
        lambda c: c.private_vulnerability_reporting("o", "r"),
    ),
    (
        "code_quality_setup",
        f"{API}/repos/o/r/code-quality/setup",
        lambda c: c.code_quality_setup("o", "r"),
    ),
    (
        "codeql_default_setup",
        f"{API}/repos/o/r/code-scanning/default-setup",
        lambda c: c.codeql_default_setup("o", "r"),
    ),
    (
        "workflow_state",
        f"{API}/repos/o/r/actions/workflows/ci.yaml",
        lambda c: c.workflow_state("o", "r", ".github/workflows/ci.yaml"),
    ),
    (
        "workflow_run",
        f"{API}/repos/o/r/actions/runs/7",
        lambda c: c.workflow_run("o", "r", 7, default_branch="main"),
    ),
]


@pytest.mark.parametrize(
    ("url", "read", "body"),
    [
        pytest.param(
            url,
            read,
            body,
            id=f"{name}-{kind}",
        )
        for name, url, read in _NONE_READS
        for kind, body in (("html", _HTML), ("list", json.dumps([1]).encode()))
    ],
)
@respx.mock
async def test_malformed_body_reads_as_unknown(
    client: GitHubClient,
    url: str,
    read: Callable[[GitHubClient], Coroutine[Any, Any, object]],
    body: bytes,
) -> None:
    respx.get(url).mock(return_value=httpx.Response(200, content=body))
    assert await read(client) is None
