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


def _rules_amended_on(text: str, day: str, needle: str) -> set[int]:
    rules = text.split("## Rules", 1)[1].split("\n## ", 1)[0]
    found: set[int] = set()
    current = 0
    for ln in rules.splitlines():
        m = re.match(r"^(\d+)\. \*\*", ln)
        if m:
            current = int(m.group(1))
        if f"amended {day}" in ln and needle in ln:
            found.add(current)
    return found


def test_decision_0077_records_the_per_client_throttle_amendment():
    """launch review r1 / r9 I2 (op ruling R1, 2026-12-05): the appliance has no tunnel, so r6
    no longer stands as its recovery path; the front window is per client, the address comes from
    the X-Real-IP nginx sets (r2), and 0067 r3/r5 record the digest-only address and the stateless
    token. The rejected alternative is marked adopted."""
    text = _DOC.read_text(encoding="utf-8")
    assert _rules_amended_on(text, "2026-12-05", "R1") == {2, 6}
    for needle in (
        "proxy_set_header X-Real-IP $remote_addr",
        "underscores_in_headers off",
        "zone=autohotfix_auth:1m rate=10r/m",
        "burst=5",
        "the full address, IPv4 or IPv6",
        "Not the IPv6 /64",
        "so it does not bound",
        "4096 client buckets",
        "never locks",
        "a lock is never evicted",
        "Adopted 2026-12-05",
    ):
        assert needle in text, needle
    g067 = (_DIR / "0067-board-access.md").read_text(encoding="utf-8")
    assert _rules_amended_on(g067, "2026-12-05", "launch review r1") == {3, 5}
    assert "keyed digest" in g067 and "stateless" in g067
