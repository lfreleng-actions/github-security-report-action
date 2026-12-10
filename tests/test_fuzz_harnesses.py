# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Replay fuzz corpus seeds and verify each oracle rejects a wrong answer."""

from __future__ import annotations

import base64

import pytest
from fuzz import fuzz_config, fuzz_patterns, fuzz_renderers

from github_security_report.config.loader import loads
from github_security_report.config.models import Config
from github_security_report.config.schema import ConfigError
from github_security_report.matching import compile_patterns
from github_security_report.scope import RepoRef


@pytest.mark.parametrize("seed", fuzz_config.SEEDS)
def test_config_seeds_replay(seed: bytes) -> None:
    fuzz_config.fuzz_one_input(seed)


def test_valid_config_seeds_are_accepted() -> None:
    assert isinstance(loads(fuzz_config.SEEDS[0].decode()), Config)
    encoded = fuzz_config.SEEDS[1].decode()
    assert isinstance(loads(encoded), Config)
    assert isinstance(loads(base64.b64decode(encoded).decode()), Config)


@pytest.mark.parametrize("seed", fuzz_patterns.SEEDS)
def test_pattern_and_selection_seeds_replay(seed: bytes) -> None:
    fuzz_patterns.fuzz_one_input(seed)


@pytest.mark.parametrize(
    "seed",
    [
        pytest.param(
            seed,
            marks=pytest.mark.xfail(
                strict=True,
                reason="Known Markdown backslash escaping defect, fixed next",
            ),
        )
        if seed == b"a\\|b"
        else seed
        for seed in fuzz_renderers.SEEDS
    ],
)
def test_renderer_seeds_replay(seed: bytes) -> None:
    fuzz_renderers.fuzz_one_input(seed)


def test_oracles_reject_deliberately_wrong_results() -> None:
    with pytest.raises(AssertionError):
        fuzz_config.check_load_result(None, None)
    with pytest.raises(AssertionError):
        fuzz_config.check_report_day_result("monday", None, None)
    with pytest.raises(AssertionError):
        fuzz_config.check_report_day_result(
            "monday", None, ConfigError("not a weekday")
        )
    with pytest.raises(AssertionError):
        fuzz_patterns.check_compiled_patterns(
            compile_patterns(["wrong"], "test"), "expected", "test"
        )
    with pytest.raises(AssertionError):
        fuzz_patterns.check_literal_match(False)
    with pytest.raises(AssertionError):
        fuzz_patterns.check_selection_result("repo", (RepoRef("wrong"),), None)
    with pytest.raises(AssertionError):
        fuzz_renderers.check_markdown_cell("a|b")
    with pytest.raises(AssertionError):
        fuzz_renderers.check_mrkdwn("<@everyone>")
    with pytest.raises(AssertionError):
        fuzz_renderers.check_fenced_cell("bad`cell\x00")


def test_harnesses_are_the_only_python_files_importing_atheris() -> None:
    import subprocess
    from pathlib import Path

    result = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.py"],
        check=False,
        capture_output=True,
    )
    if result.returncode or not result.stdout:
        pytest.skip("Git metadata is unavailable")
    needle = "import " + "atheris"
    python_files = [
        Path(path.decode())
        for path in result.stdout.split(b"\0")
        if path and Path(path.decode()).is_file()
    ]
    importing = [path for path in python_files if needle in path.read_text()]
    assert set(importing) == {
        Path("tests/fuzz/fuzz_config.py"),
        Path("tests/fuzz/fuzz_patterns.py"),
        Path("tests/fuzz/fuzz_renderers.py"),
    }
