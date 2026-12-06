# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Every Markdown file renders on GitHub as written: a `<placeholder>` outside code is HTML there.

In the README, `<s>` struck through everything after it (licence included) and `<address>` and
`<M>` vanished. So every `<...>` in prose sits in code or is escaped as `\\<...>`.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
README = REPO / "README.md"
TAG = re.compile(r"(?<!\\)</?[A-Za-z][^>\n]*>")  # a backslash-escaped `\<x>` is text


def _prose(text: str) -> str:
    """The README without fenced blocks, inline code (which may span lines) and HTML comments."""
    text = re.sub(r"(?ms)^[ \t]*(```|~~~).*?^[ \t]*\1[^\n]*$", "", text)
    text = re.sub(r"(?s)<!--.*?-->", "", text)
    return re.sub(r"(?s)(`+)(?!`).+?(?<!`)\1(?!`)", "", text)


def _markdown_files() -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-z", "*.md"], cwd=REPO, capture_output=True,
                         check=True).stdout.decode()  # fmt: skip
    return [REPO / p for p in out.split("\0") if p]


def test_no_tag_shaped_text_in_prose():
    files = _markdown_files()
    assert README in files
    bad = {}
    for f in files:
        found = sorted(set(TAG.findall(_prose(f.read_text(encoding="utf-8")))))
        if found:
            bad[str(f.relative_to(REPO))] = found
    assert bad == {}, f"put these in code or escape them as \\<...>: {bad}"


def test_the_check_sees_a_bare_tag_and_ignores_code():
    assert TAG.findall(_prose('adds "<s> skipped"')) == ["<s>"]
    assert TAG.findall(_prose('"\\<address of \\<id>>"')) == []
    assert _prose("`a <s> b`\n```\n<p>\n```\n<!-- <x> -->").strip() == ""
    assert _prose("the message is `x: <n>\nscanned`, ok") == "the message is , ok"


def test_apt_limit_is_gone_and_the_apt_section_exists():
    """0.1.3 checks apt: the old limit line is gone and the new section has its heading."""
    for f in (REPO / "README.md", *(REPO / "docs").rglob("*.md")):
        assert "apt packages are not checked" not in f.read_text(encoding="utf-8").lower(), f
    overview = (REPO / "docs" / "overview.md").read_text(encoding="utf-8")
    assert "\n### apt and unattended-upgrades\n" in overview
