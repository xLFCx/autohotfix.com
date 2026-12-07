# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Every decision the pip slices implement is named in at least one test docstring."""

from __future__ import annotations

import ast
import re
from pathlib import Path

REQUIRED = [
    *range(1, 13),
    14,
    15,
    16,
    17,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    28,
    29,
    30,
    31,
    32,
    33,
    34,
    35,
    36,
    37,
    38,
    39,
    41,
    42,
    43,
    44,
    45,
    46,
    47,
    48,
    49,
    50,
    51,
    52,
    53,
    54,
    55,
    56,
    57,
    58,
    59,
    60,
    61,
    62,
    63,
    64,
    65,
    66,
    67,
    68,
    69,
    70,
    71,
    72,
    73,
    74,
    75,
    76,
    77,
    78,
    82,
]
_NAMED = re.compile(r"\bdecisions?\s+((?:00\d\d)(?:\s*(?:,|/|-|and)\s*00\d\d)*)", re.IGNORECASE)


def _ranges(spec: str) -> set[int]:
    nums = [int(n) for n in re.findall(r"00\d\d", spec)]
    if re.search(r"00\d\d\s*-\s*00\d\d", spec) and len(nums) == 2:
        return set(range(nums[0], nums[1] + 1))
    return set(nums)


def test_every_required_decision_is_named_in_a_test_docstring():
    """decision 0020: coverage is measured from the tests themselves, not asserted."""
    seen: set[int] = set()
    for f in Path(__file__).parent.rglob("test_*.py"):
        if f == Path(__file__):
            continue
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Module):
                doc = ast.get_docstring(node)
                for m in _NAMED.finditer(doc or ""):
                    seen |= _ranges(m.group(1))
    missing = [f"{n:04d}" for n in REQUIRED if n not in seen]
    assert not missing, f"no test docstring names decision(s): {missing}"
