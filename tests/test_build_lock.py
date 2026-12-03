# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""The locked ``build`` group must mirror ``[build-system] requires``.

uv does not lock build-system requirements, so the composite action builds
its own source without isolation against the ``build`` dependency group. That
only holds if the group names the same backend and ``uv.lock`` resolves it.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_build_group_mirrors_build_system_requires() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    requires = set(pyproject["build-system"]["requires"])
    assert set(pyproject["dependency-groups"]["build"]) == requires


def test_lock_holds_the_build_backend() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    names = {package["name"] for package in lock["package"]}
    assert {"hatchling", "hatch-vcs"} <= names
