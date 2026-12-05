# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The README renders on GitHub as written: a `<placeholder>` outside code is read as HTML.

`<s>` once struck through everything after it (licence included) and `<address>` vanished; GitHub
keeps an unknown tag's text but an HTML tag is markup. So every `<...>` in prose sits in code.
"""

from __future__ import annotations

import re
from pathlib import Path

README = Path(__file__).resolve().parents[1] / "README.md"


def _prose(text: str) -> str:
    """The README without fenced blocks, inline code (which may span lines) and HTML comments."""
    text = re.sub(r"(?ms)^[ \t]*(```|~~~).*?^[ \t]*\1[^\n]*$", "", text)
    text = re.sub(r"(?s)<!--.*?-->", "", text)
    return re.sub(r"(?s)(`+)(?!`).+?(?<!`)\1(?!`)", "", text)


def test_no_tag_shaped_text_in_prose():
    found = sorted(set(re.findall(r"</?[A-Za-z][^>\n]*>", _prose(README.read_text()))))
    assert found == [], f"wrap these in backticks: {found}"


def test_the_check_sees_a_bare_tag_and_ignores_code():
    assert re.findall(r"</?[A-Za-z][^>\n]*>", _prose('adds "<s> skipped"')) == ["<s>"]
    assert _prose("`a <s> b`\n```\n<p>\n```\n<!-- <x> -->").strip() == ""
    assert _prose("the message is `x: <n>\nscanned`, ok") == "the message is , ok"
