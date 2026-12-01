# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Decision 0075 (choosing the safety net on Setup) carries the six rules later code cites."""

from __future__ import annotations

import re
from pathlib import Path

_DOC = (
    Path(__file__).parent.parent / "docs" / "decisions" / "0075-choosing-the-safety-net-on-setup.md"
)


def test_decision_0075_has_rules_one_to_six_in_order():
    """decision 0075: later docstrings cite r1..r6, so the numbering must stay stable."""
    text = _DOC.read_text(encoding="utf-8")
    rules = text.split("## Rules", 1)[1].split("## Tests", 1)[0]
    nums = [int(m) for m in re.findall(r"^(\d+)\. \*\*", rules, re.MULTILINE)]
    assert nums == list(range(1, 7))
