# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Decision 0076 (running the onboarding steps from the board) carries the eight rules later code cites."""

from __future__ import annotations

import re
from pathlib import Path

_DIR = Path(__file__).parent.parent / "docs" / "decisions"
_DOC = _DIR / "0076-running-onboarding-steps-from-the-board.md"
_AMENDED = (
    "0052-discovery.md",
    "0054-inventory.md",
    "0056-observation.md",
    "0057-window-proposals-from-observation.md",
    "0069-board-actions.md",
    "0072-board-setup-page.md",
    "0073-board-import.md",
)


def test_decision_0076_has_rules_one_to_eight_in_order():
    """decision 0076: later docstrings cite r1..r8, so the numbering must stay stable."""
    text = _DOC.read_text(encoding="utf-8")
    assert "Status: accepted (op 2026-12-01)" in text
    rules = text.split("## Rules", 1)[1].split("## Alternatives", 1)[0]
    nums = [int(m) for m in re.findall(r"^(\d+)\. \*\*", rules, re.MULTILINE)]
    assert nums == list(range(1, 9))


def test_decision_0076_is_indexed_and_amendments_name_it():
    """decision 0076: each amended decision has a 2026-12-01 bullet that names 0076."""
    readme = (_DIR / "README.md").read_text(encoding="utf-8")
    assert "(0076-running-onboarding-steps-from-the-board.md)" in readme
    for name in _AMENDED:
        lines = (_DIR / name).read_text(encoding="utf-8").splitlines()
        assert any("amended 2026-12-01" in ln and "0076" in ln for ln in lines), name
