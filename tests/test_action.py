# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Contract tests for how ``action.yaml`` chooses and starts Python.

A composite action inherits the caller job's environment, so any uv or Python
start that lets a variable such as ``PATH``, ``UV_PYTHON`` or ``VIRTUAL_ENV``
pick the interpreter runs code the caller's checkout controls. These tests pin
the guarded ``setup-uv`` step and check that every later uv call names one
trusted interpreter by absolute path and every Python start runs isolated.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ACTION = Path(__file__).resolve().parents[1] / "action.yaml"


def _steps() -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = yaml.safe_load(ACTION.read_text())["runs"]["steps"]
    return steps


def _step(step_id: str) -> dict[str, Any]:
    return next(s for s in _steps() if s.get("id") == step_id)


def _commands() -> list[str]:
    """Every logical shell line the action runs, comments dropped."""
    commands: list[str] = []
    for step in _steps():
        script = step.get("run", "").replace("\\\n", " ")
        for line in script.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                commands.append(stripped)
    return commands


def test_setup_uv_step_takes_the_guarded_form() -> None:
    step = _step("setup-uv")
    assert step["uses"].startswith("astral-sh/setup-uv@")
    assert step["with"] == {
        "working-directory": "${{ github.action_path }}",
        "tool-bin-dir": "${{ runner.temp }}/github-security-report/bin",
        "enable-cache": False,
    }
    assert step["env"] == {
        "UV_NO_CONFIG": "1",
        "UV_NO_PROJECT": "1",
        "UV_PYTHON_PREFERENCE": "lookup-disabled",
        "UV_PYTHON_ARCH": "",
        "UV_PYTHON_INSTALL_DIR": "${{ runner.temp }}/github-security-report/python",
    }


def test_inherited_uv_no_modify_path_is_refused_before_setup_uv() -> None:
    ids = [s.get("id") for s in _steps()]
    assert ids.index("refuse-no-modify-path") < ids.index("setup-uv")
    script = _step("refuse-no-modify-path")["run"]
    env = {k: v for k, v in os.environ.items() if k != "UV_NO_MODIFY_PATH"}
    clean = subprocess.run(["bash", "-c", script], env=env, check=False)
    assert clean.returncode == 0
    for value in ("1", ""):
        refused = subprocess.run(
            ["bash", "-c", script],
            env={**env, "UV_NO_MODIFY_PATH": value},
            capture_output=True,
            check=False,
        )
        assert refused.returncode == 1


def test_python_is_installed_with_an_empty_environment() -> None:
    step = _step("python")
    assert step["working-directory"] == "${{ github.action_path }}"
    assert step["env"]["UV"] == "${{ steps.setup-uv.outputs.uv-path }}"
    assert step["env"]["INSTALL_DIR"] == (
        "${{ runner.temp }}/github-security-report/python"
    )
    uv_calls = [c for c in _commands() if '"$UV" python' in c]
    assert len(uv_calls) == 2
    for command in uv_calls:
        assert command.split('"$UV"')[0].endswith('env -i "${clean[@]}" '), command
    assert '"$INSTALL_DIR"/*) ;;' in step["run"]


def test_uv_is_never_looked_up_on_path() -> None:
    bare = re.compile(r"(^|[;&|(]\s*|\$\()(uv|uvx|python3?)\s")
    assert [c for c in _commands() if bare.search(c)] == []


def test_every_uv_call_names_the_trusted_interpreter() -> None:
    commands = [c for c in _commands() if '"$UV"' in c and '"$UV" python' not in c]
    assert commands
    for command in commands:
        assert re.search(r'--python "\$[A-Z_]+[^"]*"', command), command
        assert "--no-config" in command, command
        assert "--system" not in command, command
        assert "--managed-python" not in command, command


def test_tool_runs_isolated_from_the_trusted_environment() -> None:
    script = _step("run")["run"]
    assert "uvx" not in script
    # The caller's PYTHONPATH, PYTHONHOME and active environment are dropped
    # before uv starts any Python, the local-source build backend included.
    assert "PYTHON*|__PYVENV_LAUNCHER__|VIRTUAL_ENV|CONDA_*|UV_PYTHON*|" in script
    assert 'unset "$name"' in script
    assert (
        '"$VENV/bin/python" -I "$VENV/bin/github-security-report" "${args[@]}"'
        in script
    )


_WATCHED = (
    "SETUPTOOLS_SCM_PRETEND_VERSION",
    "SETUPTOOLS_SCM_PRETEND_METADATA",
    "UV_PROJECT_ENVIRONMENT",
)


def _run_step(
    tmp_path: Path, **extra: str
) -> tuple[subprocess.CompletedProcess[str], list[dict[str, Any]]]:
    """Run the ``run`` step's script with stub uv and venv Python.

    The stub uv records each call's arguments and the variables in
    ``_WATCHED`` as it sees them, one JSON object per line.
    """
    log = tmp_path / "uv.log"
    stub = tmp_path / "uv"
    stub.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        f"with open({str(log)!r}, 'a') as f:\n"
        "    f.write(json.dumps({'args': sys.argv[1:], 'env': "
        f"{{k: os.environ.get(k) for k in {_WATCHED!r}}}}}) + '\\n')\n"
    )
    stub.chmod(0o755)
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    python = venv / "bin" / "python"
    python.write_text("#!/bin/sh\nexit 0\n")
    python.chmod(0o755)
    action_path = tmp_path / "action"
    action_path.mkdir()
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "GIT_CEILING_DIRECTORIES": str(tmp_path),
        "TOKEN_ENV": "GITHUB_TOKEN",
        "TOKEN_VALUE": "token",
        "INPUT_SCOPE": "repo",
        "ACTION_PATH": str(action_path),
        "ACTION_REF": "",
        "TOOL_VERSION": "",
        "UV": str(stub),
        "TRUSTED_PYTHON": "/trusted/python3",
        "VENV": str(venv),
        **extra,
    }
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", _step("run")["run"]],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    calls = [
        json.loads(line)
        for line in (log.read_text() if log.exists() else "").splitlines()
    ]
    return result, calls


def _pretend_version(calls: list[dict[str, Any]]) -> str | None:
    versions: set[str | None] = {
        c["env"]["SETUPTOOLS_SCM_PRETEND_VERSION"] for c in calls
    }
    assert len(versions) == 1, calls
    return versions.pop()


@pytest.mark.xfail(strict=True, reason="own-source route not yet implemented")
def test_default_route_syncs_the_action_source_from_the_lock(tmp_path: Path) -> None:
    result, calls = _run_step(tmp_path)
    assert result.returncode == 0, result.stderr
    assert [c["args"][0] for c in calls] == ["sync", "sync"]
    action_path = str(tmp_path / "action")
    for call in calls:
        args = call["args"]
        assert args[args.index("--project") + 1] == action_path
        assert args[args.index("--python") + 1] == "/trusted/python3"
        assert args[args.index("--group") + 1] == "build"
        for flag in ("--no-config", "--locked", "--no-dev", "--no-editable"):
            assert flag in args, args
        assert call["env"]["UV_PROJECT_ENVIRONMENT"] == str(tmp_path / "venv")
    assert "--no-install-project" in calls[0]["args"]
    second = calls[1]["args"]
    assert "--no-install-project" not in second
    assert second[second.index("--no-build-isolation-package") + 1] == (
        "github-security-report"
    )


@pytest.mark.xfail(strict=True, reason="own-source route not yet implemented")
def test_default_route_needs_no_pinned_release(tmp_path: Path) -> None:
    script = _step("run")["run"]
    assert ".github/" not in script
    result, calls = _run_step(tmp_path)
    assert result.returncode == 0, result.stderr
    assert not any("github-security-report==" in a for c in calls for a in c["args"])


@pytest.mark.xfail(strict=True, reason="own-source route not yet implemented")
@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        ("v1.2.3", "1.2.3"),
        ("1.2.3", "1.2.3"),
        ("0123456789abcdef0123456789abcdef01234567", "0.0.0+g0123456789ab"),
        ("main", "0.0.0+dev"),
    ],
)
def test_own_source_version_names_the_pinned_ref(
    tmp_path: Path, ref: str, expected: str
) -> None:
    result, calls = _run_step(tmp_path, ACTION_REF=ref)
    assert result.returncode == 0, result.stderr
    assert _pretend_version(calls) == expected


@pytest.mark.xfail(strict=True, reason="own-source route not yet implemented")
def test_inherited_version_settings_do_not_survive(tmp_path: Path) -> None:
    result, calls = _run_step(
        tmp_path,
        ACTION_REF="main",
        SETUPTOOLS_SCM_PRETEND_VERSION="6.6.6",
        SETUPTOOLS_SCM_PRETEND_METADATA="{node='g1'}",
    )
    assert result.returncode == 0, result.stderr
    assert _pretend_version(calls) == "0.0.0+dev"
    assert {c["env"]["SETUPTOOLS_SCM_PRETEND_METADATA"] for c in calls} == {None}


@pytest.mark.parametrize(
    "event",
    [
        "schedule",
        pytest.param(
            "pull_request",
            marks=pytest.mark.xfail(
                strict=True, reason="pull_request still runs the source"
            ),
        ),
    ],
)
def test_tool_version_installs_the_published_release(
    tmp_path: Path, event: str
) -> None:
    result, calls = _run_step(tmp_path, TOOL_VERSION="9.9.9", EVENT_NAME=event)
    assert result.returncode == 0, result.stderr
    assert [c["args"][0] for c in calls] == ["venv", "pip"]
    assert calls[1]["args"][:2] == ["pip", "install"]
    assert "github-security-report==9.9.9" in calls[1]["args"]
