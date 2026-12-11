# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz regex compilation, safe name matching, and repository selection."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

_WHERE = "fuzz exclusion"
SEEDS = (
    b"repo-name",
    b"LFRELENG-ACTIONS",
    b"owner/repo",
    b"repo,owner/repo,",
    b"a{999999999999999999999999999999}",
    b"(" * 1100 + b"a" + b")" * 1100,
    b"repo//name",
    b"",
)


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        return data.decode("utf-8", "surrogateescape")


def check_compiled_patterns(result: object, pattern: str, where: str) -> None:
    """Check that compilation preserves each pattern and case-insensitive mode."""
    assert type(result) is tuple
    assert len(result) == 1
    compiled = result[0]
    assert isinstance(compiled, re.Pattern)
    assert compiled.pattern == pattern
    assert compiled.flags & re.IGNORECASE
    assert where


def check_literal_match(result: object) -> None:
    """A safely escaped pattern made from a name must match that same name."""
    assert result is True


def _expected_selection(value: str) -> tuple[tuple[str | None, str], ...] | None:
    refs: list[tuple[str | None, str]] = []
    seen: set[tuple[str | None, str]] = set()
    for raw_entry in value.split(","):
        entry = raw_entry.strip()
        if not entry:
            continue
        owner, separator, name = entry.rpartition("/")
        if not name or (separator and not owner) or "/" in owner:
            return None
        ref = (owner or None, name)
        key = (ref[0].lower() if ref[0] else None, ref[1].lower())
        if key not in seen:
            seen.add(key)
            refs.append(ref)
    return tuple(refs)


def check_selection_result(
    value: str, result: object, error: BaseException | None
) -> None:
    """Check selection validity, ordered de-duplication, and round-trip shape."""
    from github_security_report.scope import RepoRef, RepoSelectionError

    expected = _expected_selection(value)
    if expected is None:
        assert isinstance(error, RepoSelectionError)
        return
    assert error is None
    assert type(result) is tuple
    assert all(isinstance(ref, RepoRef) for ref in result)
    actual = tuple((ref.owner, ref.name) for ref in result)
    assert actual == expected
    rendered = ",".join(str(ref) for ref in result)
    assert _expected_selection(rendered) == actual


def fuzz_one_input(data: bytes) -> None:
    from github_security_report.matching import compile_patterns, matches
    from github_security_report.scope import RepoSelectionError, parse_repo_selection

    text = _decode(data)
    try:
        result = compile_patterns([text], _WHERE)
    except ValueError as error:
        assert _WHERE in str(error)
    else:
        check_compiled_patterns(result, text, _WHERE)

    safe_patterns = compile_patterns([re.escape(text)], _WHERE)
    check_literal_match(matches(text, safe_patterns))

    try:
        selection_result = parse_repo_selection([text])
    except RepoSelectionError as error:
        check_selection_result(text, None, error)
    else:
        check_selection_result(text, selection_result, None)


def main() -> None:
    import atheris

    for function in (
        _decode,
        check_compiled_patterns,
        check_literal_match,
        _expected_selection,
        check_selection_result,
        fuzz_one_input,
    ):
        atheris.instrument_func(function)

    with TemporaryDirectory(prefix="security-report-pattern-seeds-") as directory:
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
