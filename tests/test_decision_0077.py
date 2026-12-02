# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Decision 0077 (LAN access through a TLS front) carries the seven rules later code cites."""

from __future__ import annotations

import re
from pathlib import Path

_DIR = Path(__file__).parent.parent / "docs" / "decisions"
_DOC = _DIR / "0077-lan-access-through-a-tls-front.md"
_AMENDED = (
    ("0067-board-access.md", (3, 5, 7)),
    ("0073-board-import.md", (1, 2)),
    ("0076-running-onboarding-steps-from-the-board.md", (1,)),
)


def _rule_of_amendments(text: str) -> set[int]:
    """The rule number each `amended 2026-12-02 ... 0077` bullet sits under."""
    rules = text.split("## Rules", 1)[1].split("\n## ", 1)[0]
    found: set[int] = set()
    current = 0
    for ln in rules.splitlines():
        m = re.match(r"^(\d+)\. \*\*", ln)
        if m:
            current = int(m.group(1))
        if "amended 2026-12-02" in ln and "0077" in ln:
            found.add(current)
    return found


def test_decision_0077_has_rules_one_to_seven_in_order():
    """decision 0077: later docstrings cite r1..r7, so the numbering must stay stable."""
    text = _DOC.read_text(encoding="utf-8")
    assert "Status: accepted (op 2026-12-02)" in text
    rules = text.split("## Rules", 1)[1].split("## Alternatives", 1)[0]
    nums = [int(m) for m in re.findall(r"^(\d+)\. \*\*", rules, re.MULTILINE)]
    assert nums == list(range(1, 8))


def test_decision_0077_is_indexed_and_amendments_sit_under_the_rule_they_change():
    """decision 0077: each amended decision has a 2026-12-02 bullet naming 0077 under the right rule."""
    readme = (_DIR / "README.md").read_text(encoding="utf-8")
    assert "(0077-lan-access-through-a-tls-front.md)" in readme
    for name, rules in _AMENDED:
        found = _rule_of_amendments((_DIR / name).read_text(encoding="utf-8"))
        assert found == set(rules), (name, found)
