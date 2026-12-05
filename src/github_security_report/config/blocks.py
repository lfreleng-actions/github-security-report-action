# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Building the ``report`` block and its nested blocks from raw JSON.

The ``report`` block is the configuration's largest, with nested blocks for
the per-category toggles, the Issues table's columns and the Workflow
Failures settings, and each nested block has rules JSON Schema cannot state
with a usable error. Those parsers live here; the top-level loader in
:mod:`~github_security_report.config.loader` calls :func:`_report_from`.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import replace
from types import MappingProxyType

from github_security_report.config.models import CategoryToggle, ReportConfig
from github_security_report.config.order import order_from
from github_security_report.config.schema import (
    REPORT_OUTPUTS,
    ConfigError,
    collecting,
)
from github_security_report.config.workflow_runs import WorkflowRunsConfig
from github_security_report.issues import RESERVED_COLUMNS
from github_security_report.matching import Pattern, compile_patterns
from github_security_report.severity import Severity, from_name
from github_security_report.summary import ExcludedDisplay, RepoList

# A publisher entry: "<repository>:<workflow file name>". The file name is one
# path segment ending in .yml or .yaml, as GitHub's workflow-by-file-name
# endpoints take it; the client percent-encodes it, so a space, "#" or "?" is
# fine. A control character is refused.
_PUBLISHER_ENTRY = re.compile(r"[A-Za-z0-9_.-]+:[^/:\x00-\x1f\x7f]+\.ya?ml")

# Characters that would break the surfaces a column header is rendered into:
# a pipe ends a Markdown table cell, a backtick can close the Slack code fence.
_UNSAFE_COLUMN = ("|", "`")


def patterns_from(raw: Iterable[str], where: str) -> tuple[Pattern, ...]:
    """Compile an exclusion list, turning a bad pattern into a ConfigError.

    An empty pattern is found in every name, so it would drop every
    repository; it is refused here rather than by the schema, whose error
    would not say which list holds it. Every bad pattern in the list is
    reported, each as ``<where>: pattern ...``.
    """
    compiled: list[Pattern] = []
    problems: list[str] = []
    for text in raw:
        if not text:
            problems.append(
                f"{where}: pattern '' is empty: it would match every repository name"
            )
            continue
        try:
            compiled.extend(compile_patterns((text,), f"{where}:"))
        except ValueError as exc:
            problems.append(str(exc))
    if problems:
        raise ConfigError(*problems)
    return tuple(compiled)


def _issue_labels_from(data: Mapping[str, list[str]]) -> Mapping[str, tuple[str, ...]]:
    """Validate and convert the ``issue_labels`` column -> labels mapping.

    Three ways a column name can break the Issues table, none of which JSON
    Schema can express as a useful error:

    * **Reusing a fixed header.** The table supplies five of its own
      (:data:`~github_security_report.issues.RESERVED_COLUMNS`). A configured
      ``Other`` shares the implicit column's counter, so those issues are shown
      twice and the class columns stop summing to ``Total``; a configured
      ``Repository`` is worse, because ``sort: ["repository"]`` would then
      resolve to a count column rather than the repository name.
    * **Differing only by case.** ``Bug`` and ``bug`` are two columns but one
      sort target, and ``ordering.resolve_terms`` matches case-insensitively.
    * **Being blank, padded, or structurally unsafe.** A blank name renders a
      column nothing can refer to; a padded one such as ``" Bug "`` could never
      be named in ``sort``, whose terms are stripped before matching; and a
      name carrying ``|``, a backtick or a control character would corrupt the
      Markdown table or Slack code fence it is rendered into, since headers go
      out verbatim.
    """
    reserved = {column.casefold(): column for column in RESERVED_COLUMNS}
    seen: set[str] = set()
    problems: list[str] = []
    for column in data:
        problem = _column_problem(column, reserved, seen)
        if problem:
            problems.append(f"report.issue_labels: column {problem}")
        seen.add(column.casefold())
    if problems:
        raise ConfigError(*problems)
    return MappingProxyType({column: tuple(labels) for column, labels in data.items()})


def _publisher_workflows_from(
    data: Mapping[str, str], base: Mapping[str, str]
) -> Mapping[str, str]:
    """Validate ``publisher_workflows`` entries and merge them over ``base``.

    Each value is ``""`` (the signal's entry turned off) or
    ``"<repository>:<workflow file name>"`` with exactly one colon, a
    repository name of letters, digits, ``_``, ``.`` and ``-``, and a file
    name ending ``.yml`` or ``.yaml`` that holds no ``/``.
    """
    problems = [
        f"report.publisher_workflows.{signal}: {value!r} is not "
        '"<repository>:<workflow file name>" (one ":", a repository name of '
        "letters, digits, '_', '.' and '-', and a file name ending .yml or "
        ".yaml with no '/')"
        for signal, value in data.items()
        if value and not _PUBLISHER_ENTRY.fullmatch(value)
    ]
    if problems:
        raise ConfigError(*problems)
    return MappingProxyType({**base, **data})


def _column_problem(column: str, reserved: Mapping[str, str], seen: set[str]) -> str:
    """What is wrong with one ``issue_labels`` column name, or ``""``."""
    folded = column.casefold()
    if not column.strip():
        return "names cannot be blank"
    if column != column.strip():
        return (
            f"{column!r} has leading or trailing whitespace; sort terms are "
            "stripped before matching, so this column could never be named in "
            "a `sort` list"
        )
    if not column.isprintable() or any(ch in column for ch in _UNSAFE_COLUMN):
        return (
            f"{column!r} contains a character that would corrupt the rendered "
            "tables; column names go into Markdown headers and Slack code "
            "fences verbatim, so they must be printable single-line text "
            "without '|' or backticks"
        )
    if folded in reserved:
        return (
            f"{column!r} collides with {reserved[folded]!r}, one of the columns "
            f"the Issues table always supplies ({', '.join(RESERVED_COLUMNS)}); "
            "choose a different name"
        )
    if folded in seen:
        return (
            f"{column!r} duplicates an earlier column differing only in case; "
            "column names must be distinct case-insensitively so they can be "
            "sorted on unambiguously"
        )
    return ""


# The report keys whose value is taken as written, with no conversion.
_REPORT_SCALARS = frozenset(
    {
        "top_n",
        "top_n_report",
        "top_n_cli",
        "top_n_slack",
        "include_archived",
        "include_test",
        "repo_min_age_days",
        "release_max_age_days",
        "codeql_stale_days",
        "dependabot_warn_threshold",
        "dependabot_error_threshold",
        "issue_age_warn_days",
        "issue_age_error_days",
        "gating",
        "graph_batch",
        "concurrency",
        "excluded_names",
        "excluded_tests_names",
    }
)


def _report_from(
    data: dict, base: ReportConfig, *, inherited: bool = True
) -> ReportConfig:
    """Merge a ``report`` block over ``base``, the settings it inherits.

    ``inherited=False`` says ``base`` only stands in for a parent block that
    failed to parse: the checks that compare this block against an inherited
    value are skipped, since the value is not the one the parent asked for.
    """
    data = dict(data)
    # Back-compat: `release_min_age_days` was the original (misleading) name for
    # the repository-age grace period now called `repo_min_age_days`. Accept it
    # as an alias and let an explicit new key win if both appear. The (single)
    # deprecation warning is emitted by build_config, which sees every block.
    if "release_min_age_days" in data:
        legacy = data.pop("release_min_age_days")
        data.setdefault("repo_min_age_days", legacy)
    result = replace(base, **{k: v for k, v in data.items() if k in _REPORT_SCALARS})
    if "fuzz_languages" in data:
        result = replace(result, fuzz_languages=tuple(data["fuzz_languages"]))
    if "ruleset_workflows" in data:
        # Merge so the built-in defaults (e.g. zizmor) survive unless overridden.
        merged = {**base.ruleset_workflows, **data["ruleset_workflows"]}
        result = replace(result, ruleset_workflows=MappingProxyType(merged))
    problems: list[str] = []
    result = _nested_from(data, result, problems, inherited=inherited)
    if "repo_list" in data:
        # The schema constrains the value to a RepoList member.
        result = replace(result, repo_list=RepoList(data["repo_list"]))
    if "excluded_display" in data:
        result = replace(
            result, excluded_display=ExcludedDisplay(data["excluded_display"])
        )
    if "excluded_tests_display" in data:
        result = replace(
            result,
            excluded_tests_display=ExcludedDisplay(data["excluded_tests_display"]),
        )
    for warn_name, error_name in (
        ("dependabot_warn_threshold", "dependabot_error_threshold"),
        ("issue_age_warn_days", "issue_age_error_days"),
    ):
        if inherited or (warn_name in data and error_name in data):
            with collecting(problems):
                _require_reachable_warning(result, warn_name, error_name)
    if problems:
        raise ConfigError(*problems)
    return result


def _nested_from(
    data: dict, result: ReportConfig, problems: list[str], *, inherited: bool
) -> ReportConfig:
    """Merge the report block's lists and nested blocks over ``result``.

    Each is checked on its own and its findings recorded in ``problems``, so
    one that fails leaves its setting inherited and the others still run.
    """
    if "exclude" in data:
        with collecting(problems):
            result = replace(
                result, exclude=patterns_from(data["exclude"], "report.exclude")
            )
    if "exclude_tests" in data:
        with collecting(problems):
            result = replace(
                result,
                exclude_tests=patterns_from(
                    data["exclude_tests"], "report.exclude_tests"
                ),
            )
    if "publisher_workflows" in data:
        # Merge, as ruleset_workflows does, so the defaults survive.
        with collecting(problems):
            result = replace(
                result,
                publisher_workflows=_publisher_workflows_from(
                    data["publisher_workflows"], result.publisher_workflows
                ),
            )
    if "issue_labels" in data:
        # Replace rather than merge: the mapping defines the Issues table's
        # column set, so merging would keep default columns the operator
        # deliberately left out.
        with collecting(problems):
            result = replace(
                result, issue_labels=_issue_labels_from(data["issue_labels"])
            )
    if "categories" in data:
        with collecting(problems):
            result = replace(
                result,
                categories=_categories_from(data["categories"], result.categories),
            )
    if "order" in data:
        with collecting(problems):
            result = replace(
                result,
                order=order_from(data["order"], result.order, inherited=inherited),
            )
    if "workflow_runs" in data:
        with collecting(problems):
            result = replace(
                result,
                workflow_runs=_workflow_runs_from(
                    data["workflow_runs"], result.workflow_runs, inherited=inherited
                ),
            )
    return result


def _workflow_runs_from(
    data: dict, base: WorkflowRunsConfig, *, inherited: bool = True
) -> WorkflowRunsConfig:
    """Merge a ``workflow_runs`` block over the inherited settings.

    ``windows`` merges per surface, so an organisation that narrows the Slack
    windows keeps the inherited report ones. A retention shorter than the
    longest window is rejected: the store would prune records a table still
    needs, and the window would quietly show less than it claims. Without
    ``inherited`` settings only the retention and windows this block sets
    itself are compared: a longer inherited window could only make a
    shortfall worse, but an inherited retention is unknown.
    """
    scalars = {
        k: v
        for k, v in data.items()
        if k
        in {
            "retention_days",
            "backfill_days",
            "include_dynamic",
            "collapse_matrix",
            "persistent_threshold",
            "min_runs",
            "fail_rate_error_threshold",
            "fail_rate_display_threshold",
            "cache",
            "cache_dir",
        }
    }
    result = replace(base, **scalars)
    if "windows" in data:
        merged = {
            **base.windows,
            **{surface: tuple(days) for surface, days in data["windows"].items()},
        }
        result = replace(result, windows=MappingProxyType(merged))
    if "exclude_workflows" in data:
        result = replace(result, exclude_workflows=tuple(data["exclude_workflows"]))
    retention: int | None = result.retention_days
    longest = result.longest_window
    if not inherited:
        retention = data.get("retention_days")
        longest = max(
            (d for days in data.get("windows", {}).values() for d in days), default=0
        )
    if retention is not None and retention < longest:
        raise ConfigError(
            f"report.workflow_runs.retention_days: {retention} is "
            f"shorter than the longest configured window "
            f"({longest} days); the store would prune records a "
            "table still shows"
        )
    return result


def _require_reachable_warning(
    report: ReportConfig, warn_name: str, error_name: str
) -> None:
    """Reject an error threshold that leaves its warning level unreachable.

    The error level is checked first, so a warning threshold at or above it
    can never be reached: every value that would warn has already errored.
    Rejecting beats silently ignoring one of the two knobs the operator
    deliberately set. A zero error threshold is exempt -- that is the
    documented way to turn the error level off, leaving a warning-only
    configuration.
    """
    warn = getattr(report, warn_name)
    error = getattr(report, error_name)
    if error and error <= warn:
        raise ConfigError(
            f"report.{error_name}: {error} must be greater than "
            f"report.{warn_name} ({warn}), or 0 to disable the error level; "
            "otherwise the warning level can never be reached"
        )


def _categories_from(
    data: dict, base: Mapping[str, CategoryToggle]
) -> Mapping[str, CategoryToggle]:
    """Merge a ``categories`` block over the inherited toggles.

    Each category is merged independently and key-by-key, so an org override
    that flips a single output leaves the inherited ``enabled`` switch and the
    other outputs untouched. An exclusion list is one key: an override
    replaces the inherited list rather than adding to it, like ``sort``.
    """
    merged: dict[str, CategoryToggle] = dict(base)
    problems: list[str] = []
    for key, raw in data.items():
        with collecting(problems):
            merged[key] = _category_from(key, raw, merged.get(key, CategoryToggle()))
    if problems:
        raise ConfigError(*problems)
    return MappingProxyType(merged)


def _category_from(key: str, raw: dict, current: CategoryToggle) -> CategoryToggle:
    """Merge one category's block over the toggle it inherits."""
    outputs = current.outputs
    if "outputs" in raw:
        outputs = replace(
            outputs,
            **{
                output: value
                for output, value in raw["outputs"].items()
                if output in REPORT_OUTPUTS
            },
        )
    fail_severity = current.fail_severity
    if "fail_severity" in raw:
        # The schema constrains the value to a known severity name, so
        # from_name resolves it; informational is handled explicitly as it
        # is below the security-severity scale from_name covers.
        name = raw["fail_severity"]
        fail_severity = (
            Severity.INFORMATIONAL if name == "informational" else from_name(name)
        )
    # Both exclusion lists are checked before either error is raised, so a
    # category with a bad pattern in each reports both.
    problems: list[str] = []
    lists = {"exclude": current.exclude, "exclude_tests": current.exclude_tests}
    for name in lists:
        if name in raw:
            with collecting(problems):
                lists[name] = patterns_from(
                    raw[name], f"report.categories.{key}.{name}"
                )
    if problems:
        raise ConfigError(*problems)
    return CategoryToggle(
        enabled=raw.get("enabled", current.enabled),
        outputs=outputs,
        fail_severity=fail_severity,
        top_n=raw.get("top_n", current.top_n),
        sort=tuple(raw["sort"]) if "sort" in raw else current.sort,
        repo_list=(
            RepoList(raw["repo_list"]) if "repo_list" in raw else current.repo_list
        ),
        exclude=lists["exclude"],
        exclude_tests=lists["exclude_tests"],
    )
