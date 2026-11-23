# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip lane phase 2: backup -> marker -> install as the owner -> verify -> pin sync -> drift.

Every failure from the backup on is `failed` (decision 0021). A refused pin sync or a
non-UTF-8 manifest fails the run but keeps all_checks_ran True: nothing was written to the
manifest, so the manifest re-read and pin_verify do not apply. Package rollback is not done
here: a failed run may leave the venv at new versions.
"""

from __future__ import annotations

import hashlib
import posixpath
from datetime import UTC, datetime

from autohotfix.engine.decide import Change, Decision
from autohotfix.lanes._pipparse import pin_check, verify_install
from autohotfix.lanes.pins import PinSyncRefused, sync_requirements
from autohotfix.lanes.pip._deps import dependency_check
from autohotfix.lanes.pip._lane import (
    _DRIFT_CAP,
    _LEFT_AT_NEW,
    _PIP_QUIET,
    _T_FIND,
    _T_INSTALL,
    _T_SHORT,
    _exc,
    _Lane,
    _short,
)
from autohotfix.lanes.pip._preview import _Plan, fingerprint
from autohotfix.lanes.result import LaneResult, Outcome, Step


def write(lane: _Lane, plan: _Plan, decision: Decision, now: datetime, tag: str) -> LaneResult:
    bak = f"{lane.man}.bak.{now.astimezone(UTC):%Y%m%d}-{tag}"
    marker = posixpath.join(lane.tree.path, f".autohotfix-marker-{tag}")
    try:
        return _write(lane, plan, decision, bak, marker)
    except Exception as e:  # noqa: BLE001 - never escape once a write may have happened
        lane.incomplete = True
        lane.step("unexpected_error", False, _exc(e))
        if lane.marker_sent:
            _cleanup(lane, marker)
        outcome: Outcome = "failed" if lane.backups else "did_not_run"
        return lane.result(outcome, False, decision)


def _write(lane: _Lane, plan: _Plan, decision: Decision, bak: str, marker: str) -> LaneResult:
    def stop() -> LaneResult:
        return lane.result("failed", False, decision)

    res = lane.call("backup_check", ["test", "-e", bak])
    if res is None:
        return lane.result("did_not_run", False, decision)  # nothing written yet
    if res.rc == 0:
        # 0014: never overwrite a backup. Nothing written and the check gave a verdict.
        lane.step("backup_check", False, f"backup {bak} already exists")
        return lane.result("did_not_run", True, decision)
    if res.rc != 1:
        lane.miss("backup_check", f"test -e exited {res.rc}: {_short(res.stderr)}")
        return lane.result("did_not_run", False, decision)
    lane.step("backup_check", True, "free")
    lane.backups.append(bak)  # from here a backup file may exist
    res = lane.call("backup", ["cp", "-p", "--", lane.man, bak], check=False)
    if res is None:
        return stop()
    if res.rc != 0:
        lane.step("backup", False, f"cp exited {res.rc}: {_short(res.stderr)}")
        return stop()
    lane.step("backup", True, bak)
    bak_bytes = lane.read("backup_verify", bak)
    if bak_bytes is None:
        return stop()
    if hashlib.sha256(bak_bytes).hexdigest() != plan.before.sha256:
        lane.step("backup_verify", False, "backup content differs from the manifest")
        return stop()
    lane.step("backup_verify", True, "matches the manifest")
    lane.marker_sent = True
    res = lane.call("marker", ["touch", "--", marker], check=False)
    if res is None or res.rc != 0:
        if res is not None:
            lane.step("marker", False, f"touch exited {res.rc}: {_short(res.stderr)}")
        _cleanup(lane, marker)
        return stop()
    lane.step("marker", True, marker)

    ok = _install(lane, plan, decision)
    if lane.after is not None:  # 0020: the re-read ran; now did the install break a range?
        ok = dependency_check(lane, plan.py, plan.baseline) and ok
    if ok:
        ok = _pin_sync(lane, decision, bak, bak_bytes)
    else:
        _restore(lane, bak, bak_bytes)
    _root_drift(lane, marker)
    _cleanup(lane, marker)
    if lane.failed:
        return lane.result("failed", not lane.incomplete, decision)
    return lane.result("passed", not lane.incomplete, decision)


def _install(lane: _Lane, plan: _Plan, decision: Decision) -> bool:
    reqs = [f"{c.name}=={c.new}" for c in decision.changes]
    argv = [plan.py, "-I", "-m", "pip", "install", "--no-deps", "--only-binary=:all:"]
    argv += _PIP_QUIET
    lane.install_sent = True  # from here the install may have run, whatever comes back
    res = lane.call("install", [*argv, *reqs], timeout=_T_INSTALL, check=False)
    sent_ok = res is not None and res.rc == 0
    if res is not None:
        detail = " ".join(reqs) if res.rc == 0 else f"pip exited {res.rc}: {_short(res.stderr)}"
        lane.step("install", res.rc == 0, detail)
    after = fingerprint(lane, "verify_install", plan.py)
    if after is None:
        return False
    lane.after = after.versions()
    problems = verify_install(plan.before, after, decision.changes)
    lane.step("verify_install", not problems, "; ".join(problems) or "all at target")
    return sent_ok and not problems


def _pin_sync(lane: _Lane, decision: Decision, bak: str, bak_bytes: bytes) -> bool:
    raw = lane.read("pin_read", lane.man)
    if raw is None:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        lane.step("pin_read", False, "manifest is not UTF-8")
        return False
    lane.step("pin_read", True, f"{len(raw)} bytes")
    try:
        new_text, changed = sync_requirements(text, {c.name: c.new for c in decision.changes})
    except (PinSyncRefused, ValueError) as e:
        lane.step("pin_sync", False, f"pin sync refused: {e}")
        return False
    want = new_text.encode("utf-8")
    if changed:
        res = lane.call("pin_write", ["tee", "--", lane.man], input=want, check=False)
        if res is None or res.rc != 0:
            if res is not None:
                lane.step("pin_write", False, f"tee exited {res.rc}: {_short(res.stderr)}")
            # What landed was never re-read as written: the manifest checks did not run.
            lane.incomplete = True
            _restore(lane, bak, bak_bytes)
            return False
        lane.step("pin_write", True, ", ".join(changed))
    got = lane.read("manifest_reread", lane.man)
    if got is None:
        return False
    if got != want:
        lane.step("manifest_reread", False, "manifest differs from what was written")
        if changed:
            _restore(lane, bak, bak_bytes)
        return False
    lane.step("manifest_reread", True, "as written" if changed else "unchanged")
    return _pin_verify(lane, new_text, decision.changes)


def _pin_verify(lane: _Lane, text: str, changes: tuple[Change, ...]) -> bool:
    ok, detail = pin_check(text, changes)
    lane.step("pin_verify", ok, detail)
    return ok


def _restore(lane: _Lane, bak: str, bak_bytes: bytes) -> None:
    lane.manifest_restored = False  # attempted; True only once verified below
    res = lane.call("restore_manifest", ["cp", "-p", "--", bak, lane.man], check=False)
    if res is None:
        lane.steps[-1] = Step("restore_manifest", False, f"{lane.steps[-1].detail}; {_LEFT_AT_NEW}")
        return
    if res.rc != 0:
        lane.step("restore_manifest", False, f"cp exited {res.rc}; {_LEFT_AT_NEW}")
        return
    got = lane.read("restore_manifest", lane.man)
    if got is None:
        lane.steps[-1] = Step("restore_manifest", False, f"{lane.steps[-1].detail}; {_LEFT_AT_NEW}")
        return
    if got == bak_bytes:
        lane.manifest_restored = True
        lane.step("restore_manifest", True, f"restore verified; {_LEFT_AT_NEW}")
    else:
        lane.step("restore_manifest", False, f"restore NOT verified; {_LEFT_AT_NEW}")


def _root_drift(lane: _Lane, marker: str) -> None:
    argv = ["find", lane.tree.path, "-xdev", "-newer", marker, "-user", "root", "-print0"]
    res = lane.call("root_drift", argv, owner=False, timeout=_T_FIND)
    if res is None:
        return
    paths = [p.decode("utf-8", "replace") for p in res.stdout.split(b"\0") if p]
    lane.drift = tuple(paths[:_DRIFT_CAP])
    if res.rc != 0:
        lane.miss("root_drift", f"find exited {res.rc}: {_short(res.stderr)}")
        return
    if paths:
        shown = f" (showing {_DRIFT_CAP})" if len(paths) > _DRIFT_CAP else ""
        lane.step(
            "root_drift",
            False,
            f"{len(paths)} root-owned paths modified since the marker{shown}",
        )
    else:
        lane.step("root_drift", True, "none")


def _cleanup(lane: _Lane, marker: str) -> None:
    """Best effort: recorded, but never changes the outcome or all_checks_ran."""
    try:
        res = lane.r.run(["rm", "-f", "--", marker], as_user=lane.tree.owner, timeout=_T_SHORT)
    except Exception as e:  # noqa: BLE001 - best effort: only recorded
        lane.steps.append(Step("marker_cleanup", False, f"marker left behind: {_exc(e)}"))
        return
    good = not res.timed_out and res.rc == 0
    detail = "removed" if good else f"marker may be left behind: {marker}"
    lane.steps.append(Step("marker_cleanup", good, detail))
