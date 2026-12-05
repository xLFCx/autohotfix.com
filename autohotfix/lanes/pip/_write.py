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
from autohotfix.lanes._common import _T_SHORT, _exc, _Lane, _short
from autohotfix.lanes._pipparse import pin_check, verify_install
from autohotfix.lanes.pins import PinSyncRefused, sync_requirements
from autohotfix.lanes.pip._consts import (
    _LEFT_AT_NEW,
    _PIP_ENV,
    _PIP_INDEX,
    _PIP_QUIET,
    _T_INSTALL,
)
from autohotfix.lanes.pip._deps import dependency_check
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
            _drop(lane, _hashes_path(marker))
            lane.cleanup(marker)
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
        lane.cleanup(marker)
        return stop()
    lane.step("marker", True, marker)

    hashes = _hashes_path(marker)
    ok = _install(lane, plan, decision, hashes)
    if lane.after is not None:  # 0020: the re-read ran; now did the install break a range?
        ok = dependency_check(lane, plan.py, plan.baseline) and ok
    if ok:
        ok = _pin_sync(lane, decision, bak, bak_bytes)
    else:
        _restore(lane, bak, bak_bytes)
    lane.root_drift(marker)
    lane.cleanup(marker)
    if lane.failed:
        return lane.result("failed", not lane.incomplete, decision)
    return lane.result("passed", not lane.incomplete, decision)


# noclobber, then the path must be a plain file and no link (a planted link to a FIFO
# passes noclobber; B5 review round 3 N1)
_NEW_FILE = ("sh", "-c", 'set -C && cat > "$1" && test -f "$1" && ! test -h "$1"', "sh")


def _hashes_path(marker: str) -> str:
    return marker.replace(".autohotfix-marker-", ".autohotfix-hashes-", 1) + ".txt"


def _drop(lane: _Lane, path: str) -> None:
    """Best effort, like the marker cleanup: recorded, never changes the outcome."""
    try:
        res = lane.r.run(["rm", "-f", "--", path], as_user=lane.tree.owner, timeout=_T_SHORT)
        good = not res.timed_out and res.rc == 0
    except Exception:  # noqa: BLE001 - best effort: only recorded
        good = False
    lane.steps.append(Step("hashes_cleanup", good, "removed" if good else f"may be left: {path}"))


def _install(lane: _Lane, plan: _Plan, decision: Decision, hashes: str) -> bool:
    # 0002 (amended 2026-12-05, B5): install exactly the files the artifact check accepted. The
    # owner writes `name==version --hash=sha256:<digest>` lines to a file in the tree and pip
    # installs it with --require-hashes from pypi.org alone: another file fails. pip records
    # an index install, so `pip freeze` still prints `name==version`.
    reqs = [f"{c.name}=={c.new}" for c in decision.changes]
    body = "".join(
        f"{q} --hash=sha256:{plan.artifacts[c.name][1]}\n"
        for q, c in zip(reqs, decision.changes, strict=True)
    )
    # noclobber: never write through a file or symlink already at that path (review M2)
    res = lane.call("hashes_file", [*_NEW_FILE, hashes], input=body.encode(), check=False)
    if res is None or res.rc != 0:
        if res is not None:
            lane.step("hashes_file", False, f"write exited {res.rc}: {_short(res.stderr)}")
        _drop(lane, hashes)
        return False  # pip never ran: the venv is unchanged
    lane.step("hashes_file", True, hashes)
    argv = [*_PIP_ENV, plan.py, "-I", "-m", "pip", "install", "--no-deps"]
    argv += ["--only-binary=:all:", *_PIP_INDEX, "--require-hashes", *_PIP_QUIET, "-r", hashes]
    lane.install_sent = True  # from here the install may have run, whatever comes back
    res = lane.call("install", argv, timeout=_T_INSTALL, check=False)
    sent_ok = res is not None and res.rc == 0
    if res is not None:
        detail = " ".join(reqs) if res.rc == 0 else f"pip exited {res.rc}: {_short(res.stderr)}"
        lane.step("install", res.rc == 0, detail)
    _drop(lane, hashes)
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
    argv = ["cp", "-p", "--", bak, lane.man]
    res = lane.call("restore_manifest", argv, check=False, note=_LEFT_AT_NEW)
    if res is None:
        return
    if res.rc != 0:
        lane.step("restore_manifest", False, f"cp exited {res.rc}; {_LEFT_AT_NEW}")
        return
    got = lane.read("restore_manifest", lane.man, note=_LEFT_AT_NEW)
    if got is None:
        return
    if got == bak_bytes:
        lane.manifest_restored = True
        lane.step("restore_manifest", True, f"restore verified; {_LEFT_AT_NEW}")
    else:
        lane.step("restore_manifest", False, f"restore NOT verified; {_LEFT_AT_NEW}")
