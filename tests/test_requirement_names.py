# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Every requirement in ``pyproject.toml`` must spell its name in lower case.

Dependabot's uv updater rewrites a pinned requirement by searching
``pyproject.toml`` for the normalised (lower-case) package name, and that
search is case-sensitive. A requirement spelt in mixed case, such as
``types-PyYAML==...``, is never found, so the update fails with
"Content did not change!" and the pin is never bumped.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = re.compile(r"[A-Za-z0-9._-]+")


def _requirements() -> list[str]:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    lists: list[list[object]] = [
        pyproject.get("build-system", {}).get("requires", []),
        pyproject.get("project", {}).get("dependencies", []),
        *pyproject.get("project", {}).get("optional-dependencies", {}).values(),
        *pyproject.get("dependency-groups", {}).values(),
    ]
    return [entry for entries in lists for entry in entries if isinstance(entry, str)]


def test_requirements_are_found() -> None:
    assert _requirements()


def test_requirement_names_are_lower_case() -> None:
    offending = []
    for requirement in _requirements():
        match = NAME.match(requirement.strip())
        if match and match.group() != match.group().lower():
            offending.append(requirement)
    assert not offending, f"Spell these requirement names in lower case: {offending}"
