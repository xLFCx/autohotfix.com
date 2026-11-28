# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Informational inventory facts (decision 0054 r1, r6): stored, never proposed.

Timers, cron per managed-tree owner, the names in `/etc/cron.d`, container runtimes and the
`apt list --upgradable` count. Crontab text is reduced as it is read to an entry count and
the first word of each scheduled command: env lines (`NAME=value`), inline assignments and
the rest of every command line are dropped, never stored or shown (decision 0044). A host
with no `crontab` command (rc 127, or sudo's "command not found") has zero entries and a
note, and a missing `/etc/cron.d` (either of find's quote styles) is no files: neither is a
failure.
"""

from __future__ import annotations

import re
import shlex

from autohotfix.config._validate import _USER_RE
from autohotfix.inventory.probes import Section, run_ok
from autohotfix.inventory.trees import missing_lines
from autohotfix.inventory.web import _present
from autohotfix.target.runner import Runner, TargetUnreachable

TIMERS = ["systemctl", "list-timers", "--all", "--no-legend"]
CRON_D = ["find", "/etc/cron.d", "-mindepth", "1", "-maxdepth", "1", "-printf", "%f\\0"]
APT = ["apt", "list", "--upgradable"]
_UNIT_RE = re.compile(r"[A-Za-z0-9:_.@-]+\.(timer|service|target)")
_ENV_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\s*=")
_SCHED_RE = re.compile(r"(?:@\S+|(?:\S+\s+){4}\S+)\s+(.*)")
_PCT_RE = re.compile(r"(?<!\\)%")
_ASSIGN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
UNPARSED = "(unparsed)"
_WORD_RE = re.compile(r"[A-Za-z0-9_./+-]{1,64}")
_UPGRADABLE_RE = re.compile(r"[^\s/]+/\S+\s")
_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_CRON_D_MISSING = missing_lines(["/etc/cron.d"])
NO_CRONTAB = "crontab not installed: no user crontabs"


def _timer_rows(text: str) -> tuple[list[tuple[str, str]], int]:
    """(timer, activated-unit-or-"(other)") rows of ``list-timers`` output, and the other lines."""
    rows: list[tuple[str, str]] = []
    other = 0
    for line in text.splitlines():
        cols = line.split()
        if not cols:
            continue
        if len(cols) >= 2 and _UNIT_RE.fullmatch(cols[-2]) and cols[-2].endswith(".timer"):
            rows.append((cols[-2], cols[-1] if _UNIT_RE.fullmatch(cols[-1]) else "(other)"))
        else:
            other += 1
    return rows, other


def timer_units(text: str) -> list[str]:
    """The activated unit names in ``list-timers`` output, first seen first, no repeats."""
    seen: dict[str, None] = {}
    for _, act in _timer_rows(text)[0]:
        if act != "(other)":
            seen.setdefault(act)
    return list(seen)


def _timers(runner: Runner) -> tuple[dict | None, str]:
    res, why = run_ok(runner, TIMERS, "list-timers")
    if res is None:
        return None, why
    rows, other = _timer_rows(res.stdout.decode("utf-8", "replace"))
    out = [{"timer": t, "activates": a} for t, a in rows]
    return {"timers": out, "unreadable_lines": other}, ""


def _first_word(line: str) -> str | None:
    """The first word of a crontab line's command; None for blank, comment and env lines.

    The command is split as the shell would (quotes, backslash escapes), so a quoted or
    escaped assignment value never becomes the word. Syntax that cannot be split safely
    (an unbalanced quote, `$(`, a backtick) or a short line gives UNPARSED, never a guess.
    """
    s = line.strip()
    if not s or s.startswith("#") or _ENV_RE.match(s):
        return None
    m = _SCHED_RE.fullmatch(s)
    if m is None or "$(" in s or "`" in s:
        return UNPARSED
    cmd = _PCT_RE.split(m.group(1), maxsplit=1)[0]  # an unescaped % starts cron's stdin
    try:
        toks = shlex.split(cmd)
    except ValueError:
        return UNPARSED
    while toks and _ASSIGN_RE.match(toks[0]):  # `NAME=value cmd`: never kept
        toks = toks[1:]
    if not toks:
        return "(none)"
    return toks[0] if _WORD_RE.fullmatch(toks[0]) else "(other)"


def _crontab(runner: Runner, owner: str) -> tuple[dict | None, str]:
    what = f"crontab -l -u {owner}"
    try:
        res = runner.run(["crontab", "-l", "-u", owner], timeout=30.0)
    except TargetUnreachable:
        return None, f"{what}: unreachable"
    if res.timed_out or res.overflow:
        return None, f"{what}: " + ("timed out" if res.timed_out else "output larger than the cap")
    if res.rc == 1 and b"no crontab for" in res.stderr:
        return {"entries": 0, "commands": []}, ""
    if res.rc == 127 or (res.rc == 1 and res.stderr.strip() == b"sudo: crontab: command not found"):
        return None, NO_CRONTAB  # no cron installed: zero entries, a note (final review I5)
    if res.rc != 0:
        return None, f"{what}: rc {res.rc}"
    words = [w for w in map(_first_word, res.stdout.decode("utf-8", "replace").splitlines()) if w]
    return {"entries": len(words), "commands": words}, ""


def _cron(runner: Runner, owners: tuple[str, ...]) -> tuple[dict | None, str]:
    per: dict[str, dict] = {}
    skipped = sorted({o for o in owners if not _USER_RE.fullmatch(o)})
    for owner in sorted({o for o in owners if _USER_RE.fullmatch(o)}):
        got, why = _crontab(runner, owner)
        if got is None and why == NO_CRONTAB:
            return {"owners": {}, "installed": False}, NO_CRONTAB  # ok, with a note
        if got is None:
            return None, why
        per[owner] = got
    if skipped:  # never into argv; the section is then incomplete
        return None, f"crontab: owner name(s) not a POSIX user name, not read: {len(skipped)}"
    return {"owners": per}, ""


def _cron_d(runner: Runner) -> tuple[dict | None, str]:
    try:
        res = runner.run(CRON_D, timeout=30.0)
    except TargetUnreachable:
        return None, "cron.d: unreachable"
    if res.timed_out or res.overflow:
        return None, "cron.d: " + ("timed out" if res.timed_out else "output larger than the cap")
    err = res.stderr.decode("utf-8", "replace").strip()
    if res.rc == 1 and err in _CRON_D_MISSING:  # either quote style (C or UTF-8 locale)
        return {"files": [], "missing": True}, ""
    if res.rc != 0:
        return None, f"cron.d: rc {res.rc}"
    names = [n.decode("ascii", "replace") for n in res.stdout.split(b"\0") if n]
    good = sorted(n for n in names if _NAME_RE.fullmatch(n))
    return {"files": good, "other_names": len(names) - len(good)}, ""


def _containers(runner: Runner) -> tuple[dict | None, str]:
    out: dict[str, bool] = {}
    for binary in ("docker", "podman"):
        there, why = _present(runner, binary)
        if there is None:
            return None, why
        out[binary] = there
    return out, ""


def _apt(runner: Runner) -> tuple[dict | None, str]:
    res, why = run_ok(runner, APT, "apt list --upgradable")
    if res is None:
        return None, why
    lines = res.stdout.decode("utf-8", "replace").splitlines()
    return {"upgradable": sum(1 for ln in lines if _UPGRADABLE_RE.match(ln))}, ""


def read(runner: Runner, owners: tuple[str, ...]) -> Section:
    """Every part is kept with its own ok and reason; the Section is ok only when all ran."""
    parts: dict[str, dict] = {}
    whys: list[str] = []
    notes: list[str] = []  # a part that ran, with something to say (no crontab installed)
    for name, probe in (
        ("timers", lambda: _timers(runner)),
        ("cron", lambda: _cron(runner, owners)),
        ("cron_d", lambda: _cron_d(runner)),
        ("containers", lambda: _containers(runner)),
        ("apt", lambda: _apt(runner)),
    ):
        data, why = probe()
        if data is None:
            parts[name] = {"ok": False, "why": why}
            whys.append(why)
        else:
            parts[name] = {"ok": True, "data": data, **({"note": why} if why else {})}
            notes += [why] if why else []
    return Section(not whys, parts, "; ".join([*whys, *notes]))
