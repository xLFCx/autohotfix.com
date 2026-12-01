# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Decision 0074 (board hypervisor connection) carries the twelve rules later code cites."""

from __future__ import annotations

import re
from pathlib import Path

_DOC = Path(__file__).parent.parent / "docs" / "decisions" / "0074-board-hypervisor-connection.md"


def test_decision_0074_has_rules_one_to_twelve_in_order():
    """decision 0074: later docstrings cite r1..r12, so the numbering must stay stable."""
    text = _DOC.read_text(encoding="utf-8")
    rules = text.split("## Rules", 1)[1].split("## Tests", 1)[0]
    nums = [int(m) for m in re.findall(r"^(\d+)\. \*\*", rules, re.MULTILINE)]
    assert nums == list(range(1, 13))
