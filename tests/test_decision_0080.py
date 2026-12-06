# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Decision 0080 (apt updates beside unattended-upgrades) carries the six rules later code cites."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).parent.parent
_DIR = _ROOT / "docs" / "decisions"
_DOC = _DIR / "0080-apt-beside-unattended-upgrades.md"
_AMENDED = (("0061-what-raises-an-alert.md"), ("0064-vulnerability-detection.md"))


def test_decision_0080_has_rules_one_to_six_in_order_and_the_fixed_sections():
    """decision 0080: later tasks cite r1..r6, so the numbering and sections must stay stable."""
    text = _DOC.read_text(encoding="utf-8")
    assert "Status: accepted (op 2026-12-05)" in text
    assert "Area: F. OS packages" in text
    rules = text.split("## Rules", 1)[1].split("\n## ", 1)[0]
    nums = [int(m) for m in re.findall(r"^(\d+)\. \*\*", rules, re.MULTILINE)]
    assert nums == list(range(1, 7))
    for heading in ("## Non-goals", "## Anti-goals", "## Alternatives", "## Tests"):
        assert heading in text


def test_decision_0080_states_the_fixed_strings_code_copies():
    """decision 0080: row whys, notice and alert titles are written down once, here."""
    text = _DOC.read_text(encoding="utf-8")
    for needle in (
        "could not tell whether unattended-upgrades is on",
        "unattended-upgrades will install this",
        "unattended-upgrades has not installed this (held back, filtered by its origins, or failing); see its log",
        "regular update; unattended-upgrades on this host is not set to install it",
        "apt installs off in config",
        "apt mode <host>: unattended-upgrades is now on|off",
        "<n> security updates pending on <host>",
        "`apt_watch`",
        "`apt_busy`",
        "`apt_security/<host>`",
        "`apt_unoffered/<host>`",
        "`urgent`",
        "`notice`",
        "`apt.enabled: false`",
    ):
        assert needle in text, needle


def test_decision_0080_is_indexed_and_amends_0061_and_0064():
    """decisions 0080, 0061, 0064: the index lists 0080 and both amended decisions name it."""
    readme = (_DIR / "README.md").read_text(encoding="utf-8")
    assert "(0080-apt-beside-unattended-upgrades.md)" in readme
    for name in _AMENDED:
        text = (_DIR / name).read_text(encoding="utf-8")
        assert re.search(r"amended 2026-12-05, 0080", text), name
    r64 = (_DIR / "0064-vulnerability-detection.md").read_text(encoding="utf-8")
    assert "7. **What reaches the person for apt" in r64
    assert "not offered by this host's apt sources" in r64
    assert "Debian:13" in r64 and "Ubuntu:24.04:LTS" in r64
    r61 = (_DIR / "0061-what-raises-an-alert.md").read_text(encoding="utf-8")
    for needle in ("apt_security/<host>", "apt_unoffered/<host>", "`urgent`", "`notice`"):
        assert needle in r61, needle


def test_decision_0080_passes_the_leak_gate():
    """decision 0080: public text stays generic; the leak gate over the touched files exits 0."""
    files = [str(_DOC), str(_DIR / "README.md")] + [str(_DIR / n) for n in _AMENDED]
    args = [sys.executable, "-m", "tools.leak_gate"]
    denylist = os.environ.get("AUTOHOTFIX_LEAK_DENYLIST")  # the commit hook adds the private list
    if denylist:
        args += ["--denylist", denylist]
    done = subprocess.run(
        args + files, cwd=_ROOT, capture_output=True, text=True, check=False, timeout=60
    )
    assert done.returncode == 0, done.stdout + done.stderr
