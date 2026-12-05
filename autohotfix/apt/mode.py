# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Is unattended-upgrades switched on for a target host? (decisions 0080 r1, 0021)

Three read-only probes, each a fixed argv behind ``ENV``. Watch mode needs a positive
answer from all of them. Anything that could not run, returned an unexpected rc or an
unexpected shape raises ``AptModeUnknown``: an unknown answer is never install mode, or
two writers could install on one host.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime

from autohotfix.apt.probe import AptProbeFailed, _run, _text
from autohotfix.target.runner import Runner

_PKG = "unattended-upgrades"
_TIMER = "apt-daily-upgrade.timer"
_UU_KEY = "APT::Periodic::Unattended-Upgrade"
_ENABLE_KEY = "APT::Periodic::Enable"
_CFG_LINE = re.compile(r'^(\S+)\s+"([^"]*)";$')
_INTERVAL = re.compile(r"([0-9]+)[smhd]?")
_ARCH_KEY = "APT::Architecture"
_TIME = re.compile(r"^[A-Z][a-z]{2} (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC$")
_ON_STATES = ("enabled", "static", "enabled-runtime", "alias")
_OFF_STATES = ("disabled", "masked", "masked-runtime", "linked", "linked-runtime")
_OFF_ACTIVE = ("inactive", "failed")
_NOT_INSTALLED = ("un", "rc", "pn")  # dpkg knows the name, nothing is installed


@dataclass(frozen=True)
class AptMode:
    watch: bool  # True: unattended-upgrades is on (decision 0080 r1)
    why: str
    last_run: datetime | None  # apt-daily-upgrade.timer LastTriggerUSec (UTC)
    next_run: datetime | None  # NextElapseUSecRealtime (UTC)


class AptModeUnknown(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _probe(runner: Runner, argv: list[str], what: str) -> tuple[int, str, str]:
    try:
        res = _run(runner, argv, what)
    except AptProbeFailed as e:
        raise AptModeUnknown(e.reason) from e
    return res.rc, _text(res.stdout), _text(res.stderr)


def _installed(runner: Runner) -> bool:
    what = "dpkg-query unattended-upgrades"
    argv = ["dpkg-query", "-W", "-f", "${db:Status-Abbrev}", "--", _PKG]
    rc, out, err = _probe(runner, argv, what)
    if rc == 1 and "no packages found" in (err + out).lower():
        return False
    if rc != 0:
        raise AptModeUnknown(f"{what}: rc {rc}")
    status = out.strip()
    if status == "ii":
        return True
    if status in _NOT_INSTALLED:
        return False
    raise AptModeUnknown(f"{what}: unexpected status {status[:20]!r}")


def _interval_on(v: str) -> bool | None:
    """True/False for a periodic value (`always`, `N`, `Nd`...); None when unreadable."""
    if v == "always":
        return True
    m = _INTERVAL.fullmatch(v)
    return None if m is None else int(m.group(1)) > 0


def _periodic_on(runner: Runner) -> str | None:
    """None when switched on, else the reason it is off."""
    what = "apt-config dump"
    rc, out, _err = _probe(runner, ["apt-config", "dump"], what)
    if rc != 0:
        raise AptModeUnknown(f"{what}: rc {rc}")
    vals: dict[str, str] = {}
    for line in out.splitlines():
        m = _CFG_LINE.match(line.strip())
        if m:
            vals[m.group(1)] = m.group(2).strip()
    if _ARCH_KEY not in vals:  # proof the tool ran and printed its configuration
        raise AptModeUnknown(f"{what}: no configuration printed")
    on: dict[str, bool] = {}
    for key in (_UU_KEY, _ENABLE_KEY):
        if key in vals:
            flag = _interval_on(vals[key])
            if flag is None:
                raise AptModeUnknown(f"{what}: {key} unreadable")
            on[key] = flag
    if not on.get(_UU_KEY, False):
        return "unattended-upgrades switched off in apt config"
    if not on.get(_ENABLE_KEY, True):
        return "apt periodic jobs switched off in apt config"
    return None


def _utc(value: str, key: str) -> datetime | None:
    if value in ("", "n/a", "0"):
        return None
    m = _TIME.match(value)
    if not m:
        raise AptModeUnknown(f"systemctl show: {key} unreadable")
    try:
        return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    except ValueError as e:
        raise AptModeUnknown(f"systemctl show: {key} unreadable") from e


def _timer(runner: Runner) -> tuple[str | None, datetime | None, datetime | None]:
    """(reason it is off or None when on, last run, next run)."""
    what = f"systemctl show {_TIMER}"
    keys = ("UnitFileState", "ActiveState", "NextElapseUSecRealtime", "LastTriggerUSec")
    argv = ["TZ=UTC", "systemctl", "show"]
    for k in keys:
        argv += ["-p", k]
    argv += ["--", _TIMER]
    rc, out, _err = _probe(runner, argv, what)
    if rc != 0:
        raise AptModeUnknown(f"{what}: rc {rc}")
    vals: dict[str, str] = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if sep and k in keys:
            vals[k] = v.strip()
    if set(vals) != set(keys):
        raise AptModeUnknown(f"{what}: missing keys")
    last = _utc(vals["LastTriggerUSec"], "LastTriggerUSec")
    nxt = _utc(vals["NextElapseUSecRealtime"], "NextElapseUSecRealtime")
    unit, active = vals["UnitFileState"], vals["ActiveState"]
    if unit in _OFF_STATES:
        return f"timer {unit}", last, nxt
    if unit not in _ON_STATES:
        raise AptModeUnknown(f"{what}: unexpected UnitFileState {unit[:20]!r}")
    if active in _OFF_ACTIVE:
        return f"timer {active}", last, nxt
    if active != "active":
        raise AptModeUnknown(f"{what}: unexpected ActiveState {active[:20]!r}")
    return None, last, nxt


def read_mode(runner: Runner) -> AptMode:
    """Watch mode only on a positive answer from all three probes; else install or unknown."""
    if not _installed(runner):
        return AptMode(False, "unattended-upgrades not installed", None, None)
    off = _periodic_on(runner)
    if off:
        return AptMode(False, off, None, None)
    off, last, nxt = _timer(runner)
    if off:
        return AptMode(False, off, last, nxt)
    return AptMode(True, "unattended-upgrades on", last, nxt)
