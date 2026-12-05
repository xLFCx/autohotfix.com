# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Decision 0078 (the appliance image) carries the ten rules later code cites."""

from __future__ import annotations

import re
from pathlib import Path

_DIR = Path(__file__).parent.parent / "docs" / "decisions"
_DOC = _DIR / "0078-the-appliance-image.md"
_AMENDED = (
    ("0067-board-access.md", (1, 4)),
    ("0077-lan-access-through-a-tls-front.md", (3,)),
)


def _rule_of_amendments(text: str) -> set[int]:
    """The rule number each `amended 2026-12-04 ... 0078` bullet sits under."""
    rules = text.split("## Rules", 1)[1].split("\n## ", 1)[0]
    found: set[int] = set()
    current = 0
    for ln in rules.splitlines():
        m = re.match(r"^(\d+)\. \*\*", ln)
        if m:
            current = int(m.group(1))
        if "amended 2026-12-04" in ln and "0078" in ln:
            found.add(current)
    return found


def test_decision_0078_has_rules_one_to_ten_in_order_and_the_fixed_sections():
    """decision 0078: later tasks cite r1..r10, so the numbering and sections must stay stable."""
    text = _DOC.read_text(encoding="utf-8")
    assert "Status: accepted (op 2026-12-04)" in text
    rules = text.split("## Rules", 1)[1].split("\n## ", 1)[0]
    nums = [int(m) for m in re.findall(r"^(\d+)\. \*\*", rules, re.MULTILINE)]
    assert nums == list(range(1, 11))
    for heading in ("## Non-goals", "## Anti-goals", "## Alternatives", "## Tests"):
        assert heading in text


def test_decision_0078_is_indexed_and_amendments_sit_under_the_rule_they_change():
    """decision 0078: each amended decision has a 2026-12-04 bullet naming 0078 under the right rule."""
    readme = (_DIR / "README.md").read_text(encoding="utf-8")
    assert "(0078-the-appliance-image.md)" in readme
    for name, rules in _AMENDED:
        found = _rule_of_amendments((_DIR / name).read_text(encoding="utf-8"))
        assert found == set(rules), (name, found)


def test_decision_0078_states_the_load_bearing_constants():
    """decision 0078: exact values later tasks copy are written down once, here."""
    text = _DOC.read_text(encoding="utf-8")
    for needle in (
        "0123456789ABCDEFGHJKMNPQRSTVWXYZ",
        "ahf-data",
        "autohotfix-data v1",
        "autohotfix-data v2",
        "*/5 * * * *",
        "7,22,37,52 * * * *",
        "40 3 * * *",
        "TERM/150/KILL/5",
        "autohotfix-release",
        "release@autohotfix.com",
        "192.0.2.50",
        "never written to persistent storage",
    ):
        assert needle in text, needle
    assert "192.168." not in text


def test_decision_0078_records_the_2026_12_05_root_boundary_amendments():
    """launch review B4 / r9: the layout, marker, console and patch amendments sit under r4, r5,
    r7 and r8, and name what code copies: owners, modes and directory names. r1 carries the
    per-client claim window (r9 I2)."""
    text = _DOC.read_text(encoding="utf-8")
    rules = text.split("## Rules", 1)[1].split("\n## ", 1)[0]
    found: set[int] = set()
    current = 0
    for ln in rules.splitlines():
        m = re.match(r"^(\d+)\. \*\*", ln)
        if m:
            current = int(m.group(1))
        if "amended 2026-12-05" in ln:
            found.add(current)
    # r1: the per-client claim window (launch review r9 I2); r6: the TLS backup prune (p27 G5 D);
    # r3: IPv6 alone never re-issues the certificate (0.1.1)
    assert found == {1, 3, 4, 5, 6, 7, 8}
    for needle in (
        "B4",
        "r9 C1",
        "`root:autohotfix` 0750",
        "`state/`",
        "`ssh/known_hosts`",
        "`tls/`",
        "`appliance-root/`",
        "--tls-dir",
        "no migration",
        "trusted_schema=OFF",
        "must be root's",
        "at most 64 KiB",
        "up to 64 MiB",
        "/run/autohotfix-tls-decode",
        "printable ASCII",
        "re-issued under new inodes",
        "never chowned (its mode is only narrowed to 0600",
        "`private_decode`",
    ):
        assert needle in text, needle
