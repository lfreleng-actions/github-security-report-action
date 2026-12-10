# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz the Markdown and Slack text renderers' documented cell contracts."""

from __future__ import annotations

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

SEEDS = (
    b"ordinary text",
    b"a\\|b",
    b"left [link] | right",
    b"<@channel> & <https://example.test>",
    b"`fence`\nnext\trow",
    b"\x00\x1f\x7f\xe2\x80\xa8\xe2\x80\xa9",
    b"\xed\xa0\x80",
    b"\xed\xb0\x80",
)
_LINE_BREAKS = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")
_MRKDWN_ENTITIES = ("&amp;", "&lt;", "&gt;")
_FENCE_CONTROLS = frozenset((*range(0x20), 0x7F, 0x2028, 0x2029))


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        return data.decode("utf-8", "surrogateescape")


def check_markdown_cell(result: object) -> None:
    """Require one Markdown cell with every pipe escaped."""
    assert type(result) is str
    assert not any(character in _LINE_BREAKS for character in result)
    for index, character in enumerate(result):
        if character != "|":
            continue
        preceding = index - 1
        while preceding >= 0 and result[preceding] == "\\":
            preceding -= 1
        assert (index - preceding - 1) % 2 == 1


def check_mrkdwn(result: object) -> None:
    """Require Slack control characters to be escaped as documented."""
    assert type(result) is str
    assert "<" not in result
    assert ">" not in result
    for index, character in enumerate(result):
        if character == "&":
            assert result.startswith(_MRKDWN_ENTITIES, index)


def check_fenced_cell(result: object) -> None:
    """Require a single-line fenced cell with no backticks or controls."""
    assert type(result) is str
    assert "`" not in result
    assert not any(ord(character) in _FENCE_CONTROLS for character in result)


def fuzz_one_input(data: bytes) -> None:
    from github_security_report.render.markdown import _cell_text
    from github_security_report.render.slack_text import _fenced_cell, _mrkdwn

    text = _decode(data)
    check_markdown_cell(_cell_text(text))
    check_mrkdwn(_mrkdwn(text))
    check_fenced_cell(_fenced_cell(text))


def main() -> None:
    import atheris

    for function in (
        _decode,
        check_markdown_cell,
        check_mrkdwn,
        check_fenced_cell,
        fuzz_one_input,
    ):
        atheris.instrument_func(function)

    with TemporaryDirectory(prefix="security-report-render-seeds-") as directory:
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
