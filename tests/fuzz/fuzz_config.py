# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz config loading and report-day parsing against their documented errors."""

from __future__ import annotations

import base64
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

_VALID_CONFIG = b'{"organizations":[{"name":"lfreleng-actions"}]}'
_WEEKDAYS = frozenset(
    {"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"}
)
SEEDS = (
    _VALID_CONFIG,
    base64.b64encode(
        b'{"slack":{"channel":"releng-scm","report_day":"tuesday"},'
        b'"organizations":[{"name":"lfreleng-actions"}]}'
    ),
    b'{"organizations":[{"name":"o","exclude":["^test-"]}]}',
    b'{"organizations":[],"report":{"top_n":',
    b"monday",
    b"always",
    b"never",
    b"",
    b'{"organizations":[{"name":"o"}],"report":{"top_n":' + b"9" * 4301 + b"}}",
    b'{"organizations":[],"report":' + b"[" * 1100 + b"0" + b"]" * 1100 + b"}",
)


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        return data.decode("utf-8", "surrogateescape")


def check_load_result(result: object, error: BaseException | None) -> None:
    """Require loads to return Config or its documented ConfigError."""
    from github_security_report.config.models import Config
    from github_security_report.config.schema import ConfigError

    if error is not None:
        assert isinstance(error, ConfigError)
    else:
        assert isinstance(result, Config)


def check_report_day_result(
    value: str, result: object, error: BaseException | None
) -> None:
    """Require report-day parsing to return ReportDay or ConfigError."""
    from github_security_report.config.models import ReportDay
    from github_security_report.config.schema import ConfigError

    normalised = value.strip().lower()
    if normalised == "always":
        expected = ReportDay(always=True)
    elif normalised == "never":
        expected = ReportDay(never=True)
    elif normalised in _WEEKDAYS:
        expected = ReportDay(days=frozenset({normalised}))
    elif not normalised:
        expected = ReportDay(days=frozenset({"tuesday"}))
    else:
        assert isinstance(error, ConfigError)
        return

    assert error is None
    assert isinstance(result, ReportDay)
    assert result == expected


def fuzz_one_input(data: bytes) -> None:
    from github_security_report.config.loader import loads, parse_report_day
    from github_security_report.config.schema import ConfigError

    raw = _decode(data)
    try:
        result = loads(raw)
    except ConfigError as error:
        check_load_result(None, error)
    else:
        check_load_result(result, None)

    try:
        day_result = parse_report_day(raw)
    except ConfigError as error:
        check_report_day_result(raw, None, error)
    else:
        check_report_day_result(raw, day_result, None)


def main() -> None:
    import atheris

    for function in (
        _decode,
        check_load_result,
        check_report_day_result,
        fuzz_one_input,
    ):
        atheris.instrument_func(function)

    with TemporaryDirectory(prefix="security-report-config-seeds-") as directory:
        corpus = Path(directory)
        for index, seed in enumerate(SEEDS):
            (corpus / f"seed-{index}").write_bytes(seed)
        argv = sys.argv.copy()
        if not any(Path(argument).is_file() for argument in argv[1:]):
            argv.append(str(corpus))
        with atheris.instrument_imports():
            atheris.Setup(argv, fuzz_one_input)
            atheris.Fuzz()


if __name__ == "__main__":
    main()
