# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The apt write: install exact versions, then verify on the host (decisions 0001, 0020, 0021,
0028).

The packages are downloaded first (0083), so a mirror that does not answer never starts a change.
Everything before `on_write_start()` can only end `did_not_run`. From the moment the
install command is sent, a problem is `failed` -- except a lock error that proves dpkg
never started (the stderr names the lock and nothing was unpacked).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from autohotfix.apt.closure import outside, simulate_install
from autohotfix.apt.download import DOWNLOAD_STEP, download
from autohotfix.apt.parse import VERSION_RE
from autohotfix.apt.preview import AptRow
from autohotfix.apt.probe import ENV, AptBusy, AptProbeFailed, dpkg_audit, installed
from autohotfix.apt.snapshot import describe, diff, skip_names, snapshot
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.target.runner import Runner, TargetUnreachable

INSTALL_TIMEOUT = 1800.0
WRITE_ENV = [*ENV, "NEEDRESTART_SUSPEND=1"]
_ALLOWED = ("auto", "risky")
_LOCK_MARKS = ("could not get lock", "lock-frontend")
_STARTED_MARKS = ("unpacking ", "preparing to unpack", "setting up ", "dpkg: error")
_INSTALL = [
    "apt-get",
    "install",
    "-q",
    "-y",
    "--only-upgrade",
    "--no-remove",
    "--no-install-recommends",
    "-o",
    "Dpkg::Options::=--force-confold",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "--",
]


INSTALL_STEP = "apt-get install"


class WriteRefused(Exception):
    """Raised by the write-start hook (on_write_start) when the change must not start: a safety
    net that cannot be taken (0048) or a reboot group that is busy (0031). Nothing is sent.
    The step is still recorded as "safety net" (reboot/change.py reads that name to tell a
    refusal before any write; renaming it would touch both and their tests)."""

    def __init__(self, why: str) -> None:
        super().__init__(why)
        self.why = why


def apt_exit_seen(res: LaneResult) -> bool:
    """True when apt's install returned an exit code: the `apt-get install` step is ok or
    records `rc N`. False (interrupted, or unknown) when it was unreachable, timed out,
    over the cap, raised, or is missing: the rollback then finishes dpkg's work first (I3)."""
    return any(s.name == INSTALL_STEP and (s.ok or s.detail.startswith("rc ")) for s in res.steps)


def _detail(b: bytes, n: int = 300) -> str:
    return b.decode("utf-8", "replace").strip()[-n:]


def _result(
    outcome, all_ran, steps, rows, before, *, sent=False, after=None, pkg_snap=None
) -> LaneResult:
    return LaneResult(
        outcome=outcome,
        all_checks_ran=all_ran,
        decision=None,
        steps=tuple(steps),
        backups=tuple(r.rollback_deb for r in rows if r.rollback_deb),
        root_drift=(),
        install_sent=sent,
        before=dict(before),
        after=after,
        write_sent=sent,
        pkg_snapshot=dict(pkg_snap or {}),
    )


def _archs(rows: Sequence[AptRow]) -> dict[str, str]:
    return {r.up.qualified: r.up.arch for r in rows}


def _gate(rows: Sequence[AptRow]) -> str | None:
    """A reason the apply must not start, or None."""
    if not rows:
        return "nothing to install"
    for r in rows:
        name = r.up.qualified
        if r.status not in _ALLOWED:
            return f"{name}: status {r.status} is not installable"
        if not r.rollback_deb:
            return f"{name}: no rollback copy"
        if not VERSION_RE.fullmatch(r.up.new) or not VERSION_RE.fullmatch(r.up.old):
            return f"{name}: invalid version"
    return None


def _closure(runner: Runner, rows: Sequence[AptRow], steps: list[Step]) -> bool | None:
    """C1: simulate the exact install; None when apt would change exactly the set, else
    all_checks_ran for the did_not_run (False: the simulate could not run)."""
    try:
        sim = simulate_install(runner, [f"{r.up.qualified}={r.up.new}" for r in rows])
    except (AptBusy, AptProbeFailed, ValueError) as e:
        steps.append(Step("change closure", False, f"could not run: {e}"))
        return False
    extra = outside(sim, {r.up.qualified: r.up.new for r in rows})
    if extra:
        steps.append(Step("change closure", False, "apt would also change: " + "; ".join(extra)))
        return True
    steps.append(Step("change closure", True, "apt changes exactly this set"))
    return None


def apply_apt(
    runner: Runner, rows: Sequence[AptRow], tag: str, on_write_start: Callable[[], None]
) -> LaneResult:
    steps: list[Step] = []
    names = [r.up.qualified for r in rows]
    why = _gate(rows)
    if why:
        steps.append(Step("precheck", False, why))
        return _result("did_not_run", False, steps, rows, {})
    try:
        before = installed(runner, names, _archs(rows))
    except (AptProbeFailed, ValueError) as e:
        steps.append(Step("installed versions", False, str(e)))
        return _result("did_not_run", False, steps, rows, {})
    moved = [
        f"{r.up.qualified} {before[r.up.qualified]} != {r.up.old}"
        for r in rows
        if before[r.up.qualified] != r.up.old
    ]
    if moved:
        steps.append(Step("installed version moved", False, "; ".join(moved)))
        return _result("did_not_run", True, steps, rows, before)
    steps.append(Step("installed versions", True, f"{len(rows)} package(s) at the planned version"))
    try:  # 0083: before the closure check, which must stay right before the first write
        steps.append(download(runner, [f"{r.up.qualified}={r.up.new}" for r in rows]))
    except (AptBusy, AptProbeFailed) as e:
        steps.append(Step(DOWNLOAD_STEP, False, f"nothing installed: {e}"))
        return _result("did_not_run", False, steps, rows, before)
    try:
        snap = snapshot(runner)
    except AptProbeFailed as e:
        steps.append(Step("package snapshot", False, str(e)))
        return _result("did_not_run", False, steps, rows, before)
    steps.append(Step("package snapshot", True, f"{len(snap)} packages"))
    if (why := _closure(runner, rows, steps)) is not None:
        return _result("did_not_run", why, steps, rows, before, pkg_snap=snap)

    try:
        on_write_start()
    except WriteRefused as e:
        steps.append(Step("safety net", False, e.why))
        return _result("did_not_run", True, steps, rows, before, pkg_snap=snap)
    except Exception as e:  # noqa: BLE001 - nothing has been sent yet
        steps.append(Step("write start", False, f"{type(e).__name__}: {e}"))
        return _result("did_not_run", False, steps, rows, before, pkg_snap=snap)
    try:
        return _write(runner, rows, names, before, snap, steps)
    except Exception as e:  # noqa: BLE001 - a write may have happened: never escape
        steps.append(Step("after write", False, f"{type(e).__name__}: {e}"))
        return _result("failed", False, steps, rows, before, sent=True, pkg_snap=snap)


def _write(runner, rows, names, before, snap, steps) -> LaneResult:
    argv = WRITE_ENV + _INSTALL + [f"{r.up.qualified}={r.up.new}" for r in rows]
    try:
        res = runner.run(argv, timeout=INSTALL_TIMEOUT)
    except TargetUnreachable as e:
        steps.append(Step(INSTALL_STEP, False, f"unreachable: {e}"))
        return _result("failed", False, steps, rows, before, sent=True, pkg_snap=snap)
    if res.timed_out or res.overflow:
        why = "timed out" if res.timed_out else "output larger than the cap"
        steps.append(Step(INSTALL_STEP, False, why))
        return _result("failed", False, steps, rows, before, sent=True, pkg_snap=snap)
    low = (res.stderr + b"\n" + res.stdout).decode("utf-8", "replace").lower()
    if (
        res.rc != 0
        and any(m in low for m in _LOCK_MARKS)
        and not any(m in low for m in _STARTED_MARKS)
    ):
        return _lock(runner, rows, names, before, snap, steps)
    if res.rc != 0:
        steps.append(Step(INSTALL_STEP, False, f"rc {res.rc}: {_detail(res.stderr)}"))
    else:
        steps.append(Step(INSTALL_STEP, True, ""))
    return _verify(runner, rows, names, before, snap, steps, res.rc == 0)


def _lock(runner, rows, names, before, snap, steps) -> LaneResult:
    """A lock error: did_not_run only when the host is provably untouched."""
    steps.append(Step(INSTALL_STEP, False, "the apt/dpkg lock is held"))
    try:
        now = installed(runner, names, _archs(rows))
        audit = dpkg_audit(runner)
    except (AptProbeFailed, ValueError) as e:
        steps.append(Step("untouched check", False, f"could not read: {e}"))
        return _result("failed", False, steps, rows, before, sent=True, pkg_snap=snap)
    steps.append(audit)
    if now == before and audit.ok:
        steps.append(Step("untouched check", True, "versions unchanged, dpkg audit clean"))
        return _result("did_not_run", True, steps, rows, before, pkg_snap=snap)
    steps.append(Step("untouched check", False, "versions or dpkg state changed"))
    return _result("failed", True, steps, rows, before, sent=True, after=now, pkg_snap=snap)


def _verify(runner, rows, names, before, snap, steps, install_ok) -> LaneResult:
    after = None
    ran = True
    ok = install_ok
    try:
        after = installed(runner, names, _archs(rows))
        wrong = [
            f"{r.up.qualified} is {after[r.up.qualified]}, want {r.up.new}"
            for r in rows
            if after[r.up.qualified] != r.up.new
        ]
        steps.append(Step("versions verified", not wrong, "; ".join(wrong)))
        ok = ok and not wrong
    except (AptProbeFailed, ValueError) as e:
        steps.append(Step("versions verified", False, f"could not read: {e}"))
        ran = ok = False
    try:
        audit = dpkg_audit(runner)
        steps.append(audit)
        ok = ok and audit.ok
    except AptProbeFailed as e:
        steps.append(Step("dpkg audit", False, f"could not run: {e}"))
        ran = ok = False
    try:
        extra = diff(snap, snapshot(runner), skip_names((r.up.qualified, r.up.arch) for r in rows))
        steps.append(Step("package set unchanged", not extra, describe(extra)))
        ok = ok and not extra
    except AptProbeFailed as e:
        steps.append(Step("package set unchanged", False, f"could not read: {e}"))
        ran = ok = False
    outcome = "passed" if ok else "failed"
    return _result(outcome, ran, steps, rows, before, sent=True, after=after, pkg_snap=snap)
