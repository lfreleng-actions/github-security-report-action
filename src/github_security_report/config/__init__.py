# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Configuration: schema, loading, token resolution, and Slack-day gating.

The tool's configuration is JSON, supplied either as a CLI file, a plain
GitHub ``vars.`` entry, or base64 inside a ``secrets.`` entry (base64 only to
stop raw JSON braces tripping GitHub's log redaction -- it is encoding, not
encryption). Tokens are referenced by environment-variable name, never embedded
literally. See ``docs/BRIEF.md`` sections 8-9.

Split across three modules -- :mod:`~github_security_report.config.schema`
(vocabulary and JSON Schema), :mod:`~github_security_report.config.models`
(typed objects and defaults), and :mod:`~github_security_report.config.loader`
(construction from raw JSON, on-disk lookup) -- and re-exported here, so
``github_security_report.config`` stays the single import surface.
"""

from __future__ import annotations

from github_security_report.config.blocks import _categories_from, _report_from
from github_security_report.config.loader import (
    DEFAULT_CACHE_DIR,
    DEFAULT_CONFIG_DIR,
    DEFAULT_CONFIG_FILE,
    _slack_from,
    build_config,
    default_cache_dir,
    default_config_path,
    find_default_config,
    load_file,
    loads,
    parse_report_day,
    resolve_token,
)
from github_security_report.config.models import (
    DEFAULT_ISSUE_LABELS,
    DEFAULT_PUBLISHER_WORKFLOWS,
    DEFAULT_RULESET_WORKFLOWS,
    CategoryToggle,
    Config,
    OrgConfig,
    OutputToggles,
    ReportConfig,
    ReportDay,
    SlackConfig,
)
from github_security_report.config.order import (
    DEFAULT_BAU,
    DEFAULT_PRIORITY,
    OrderConfig,
    OrderStyle,
    order_from,
)
from github_security_report.config.schema import (
    _TOKEN_PREFIXES,
    CONCURRENCY_MAX,
    CONFIG_SCHEMA,
    PUBLISHER_SIGNALS,
    REPORT_OUTPUTS,
    RUN_WINDOW_SURFACES,
    SEVERITY_NAMES,
    WEEKDAYS,
    ConfigError,
)
from github_security_report.config.workflow_runs import (
    DEFAULT_RUN_WINDOWS,
    WorkflowRunsConfig,
)

__all__ = [
    "CONCURRENCY_MAX",
    "CONFIG_SCHEMA",
    "DEFAULT_BAU",
    "DEFAULT_CACHE_DIR",
    "DEFAULT_CONFIG_DIR",
    "DEFAULT_CONFIG_FILE",
    "DEFAULT_ISSUE_LABELS",
    "DEFAULT_PRIORITY",
    "DEFAULT_PUBLISHER_WORKFLOWS",
    "DEFAULT_RULESET_WORKFLOWS",
    "DEFAULT_RUN_WINDOWS",
    "PUBLISHER_SIGNALS",
    "REPORT_OUTPUTS",
    "RUN_WINDOW_SURFACES",
    "SEVERITY_NAMES",
    "WEEKDAYS",
    "CategoryToggle",
    "Config",
    "ConfigError",
    "OrderConfig",
    "OrderStyle",
    "OrgConfig",
    "OutputToggles",
    "ReportConfig",
    "ReportDay",
    "SlackConfig",
    "WorkflowRunsConfig",
    "_TOKEN_PREFIXES",
    "_categories_from",
    "_report_from",
    "_slack_from",
    "build_config",
    "default_cache_dir",
    "default_config_path",
    "find_default_config",
    "load_file",
    "loads",
    "order_from",
    "parse_report_day",
    "resolve_token",
]
