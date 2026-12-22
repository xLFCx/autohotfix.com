# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm lane phase 2: backups -> marker -> in-place writes -> `npm ci` as the owner -> version
re-read -> `npm ls` check -> drift.

Every failure from the first backup on is `failed` (decision 0021). Both files are written
with `tee` (same inode and permissions) and re-read; `write_sent` is set before the first
write, so a caller rolls back a write whose restore is not proven (final review I1). When the
writes, the install, the version re-read (0020) or the dependency check fail, package.json and the
lock are restored from the backups in place; node_modules is left as it is (package rollback is not
done here).
"""

from __future__ import annotations

import hashlib
import json
import posixpath
from datetime import UTC, datetime

from autohotfix.engine.decide import Decision
from autohotfix.lanes._common import _exc, _Lane, _short
from autohotfix.lanes._snippets import NODE_PLATFORM_SNIPPET, NODE_VERSIONS_SNIPPET
from autohotfix.lanes.npm import _deps
from autohotfix.lanes.npm._consts import _LEFT_AT_NEW, _NPM_QUIET, _T_CI, _T_NODE
from autohotfix.lanes.npm._platform import HostPlatform, left_out, optional_paths
from autohotfix.lanes.npm._preview import _Plan
from autohotfix.lanes.npm._probe import lock_path
from autohotfix.lanes.result import LaneResult, Outcome


def write(lane: _Lane, plan: _Plan, decision: Decision, now: datetime, tag: str) -> LaneResult:
    day = f"{now.astimezone(UTC):%Y%m%d}-{tag}"
    live = (lane.man, lock_path(lane))
    baks = (f"{live[0]}.bak.{day}", f"{live[1]}.bak.{day}")
    marker = posixpath.join(lane.tree.path, f".autohotfix-marker-{tag}")
    try:
        return _write(lane, plan, decision, live, baks, marker)
    except Exception as e:  # noqa: BLE001 - never escape once a write may have happened
        lane.incomplete = True
        lane.step("unexpected_error", False, _exc(e))
        if lane.marker_sent:
            lane.cleanup(marker)
        outcome: Outcome = "failed" if lane.backups else "did_not_run"
        return lane.result(outcome, False, decision)


def _write(
    lane: _Lane,
    plan: _Plan,
    decision: Decision,
    live: tuple[str, str],
    baks: tuple[str, str],
    marker: str,
) -> LaneResult:
    def stop() -> LaneResult:
        return lane.result("failed", False, decision)

    for bak in baks:
        res = lane.call("backup_check", ["test", "-e", bak])
        if res is None:
            return lane.result("did_not_run", False, decision)  # nothing written yet
        if res.rc == 0:  # 0014: never overwrite a backup; a verdict, nothing written
            lane.step("backup_check", False, f"backup {bak} already exists")
            return lane.result("did_not_run", True, decision)
        if res.rc != 1:
            lane.miss("backup_check", f"test -e exited {res.rc}: {_short(res.stderr)}")
            return lane.result("did_not_run", False, decision)
    lane.step("backup_check", True, "free")
    saved: list[bytes] = []
    for src, bak, want in zip(live, baks, plan.before[:2], strict=True):
        lane.backups.append(bak)  # from here a backup file may exist
        res = lane.call("backup", ["cp", "-p", "--", src, bak], check=False)
        if res is None:
            return stop()
        if res.rc != 0:
            lane.step("backup", False, f"cp exited {res.rc}: {_short(res.stderr)}")
            return stop()
        lane.step("backup", True, bak)
        got = lane.read("backup_verify", bak)
        if got is None:
            return stop()
        if hashlib.sha256(got).hexdigest() != want:
            lane.step("backup_verify", False, f"backup {bak} differs from the previewed file")
            return stop()
        lane.step("backup_verify", True, bak)
        saved.append(got)
    lane.marker_sent = True
    res = lane.call("marker", ["touch", "--", marker], check=False)
    if res is None or res.rc != 0:
        if res is not None:
            lane.step("marker", False, f"touch exited {res.rc}: {_short(res.stderr)}")
        lane.cleanup(marker)
        return stop()
    lane.step("marker", True, marker)

    ok = _write_files(lane, live, (plan.new_pkg, plan.new_lock))
    if ok:
        ok = _install(lane, plan)
        if lane.after is not None:  # 0020: the re-read ran; did the install break a range?
            ok = _deps.dependency_check(lane, plan.home, plan.baseline) and ok
    if not ok:
        _restore(lane, live, baks, saved)
    lane.root_drift(marker)
    lane.cleanup(marker)
    if lane.failed:
        return lane.result("failed", not lane.incomplete, decision)
    return lane.result("passed", not lane.incomplete, decision)


def _write_files(lane: _Lane, live: tuple[str, str], data: tuple[bytes, bytes]) -> bool:
    lane.write_sent = True  # from here a manifest may be new, whatever comes back (I1)
    for path, want in zip(live, data, strict=True):
        res = lane.call("write", ["tee", "--", path], input=want, check=False)
        if res is None or res.rc != 0:
            if res is not None:
                lane.step("write", False, f"tee {path} exited {res.rc}: {_short(res.stderr)}")
            lane.incomplete = True  # what landed was never re-read
            return False
        lane.step("write", True, path)
    for path, want in zip(live, data, strict=True):
        got = lane.read("reread", path)
        if got is None:
            return False
        if got != want:
            lane.step("reread", False, f"{path} differs from what was written")
            return False
        lane.step("reread", True, path)
    return True


def ci_argv(tree_path: str) -> list[str]:
    """The one `npm ci` argv (apply and rollback): run as the owner with the owner's home."""
    return ["npm", "ci", "--prefix", tree_path, *_NPM_QUIET]


def _install(lane: _Lane, plan: _Plan) -> bool:
    lane.install_sent = True  # from here the install may have run, whatever comes back
    res = lane.call("install", ci_argv(lane.tree.path), timeout=_T_CI, check=False, home=plan.home)
    sent_ok = res is not None and res.rc == 0
    if res is not None:
        lane.step("install", sent_ok, "npm ci" if sent_ok else f"npm ci exited {res.rc}")
    return _verify(lane, plan) and sent_ok


def _verify(lane: _Lane, plan: _Plan) -> bool:
    """0020: each changed path at its new version, each removed path absent. An optional
    package npm does not install on this host (`_platform`) may be absent, never wrong."""
    paths = sorted([c.name for c in plan.changes] + list(plan.removed))
    got = read_versions(lane, "verify_install", paths, plan.home)
    if got is None:
        return False
    lane.after = {p: v for p, v in sorted(got.items()) if v is not None}
    bad = [c for c in plan.changes if got[c.name] != c.new]
    absent = [c.name for c in bad if got[c.name] is None]
    skip = not_for_host(lane, "verify_install", absent, plan.new_lock, plan.home)
    problems = [f"{c.name} is {got[c.name]}, expected {c.new}" for c in bad if c.name not in skip]
    problems += [f"{p} is {got[p]}, expected absent" for p in plan.removed if got[p] is not None]
    lane.step(
        "verify_install",
        not problems,
        "; ".join(problems)[:500] or "all at target" + left_note(skip),
    )
    return not problems


def left_note(skip: frozenset[str]) -> str:
    return f"; {len(skip)} optional not for this platform" if skip else ""


def not_for_host(
    lane: _Lane, name: str, absent: list[str], lock: bytes, home: str
) -> frozenset[str]:
    """The absent paths npm leaves out on this host. The host is asked only when the lock
    marks one optional; facts that cannot be read excuse nothing (recorded as a miss)."""
    text = lock.decode("utf-8", "replace")
    if not optional_paths(text) & frozenset(absent):
        return frozenset()
    res = lane.call(name, ["node", "-e", NODE_PLATFORM_SNIPPET], timeout=_T_NODE, home=home)
    if res is None:
        return frozenset()
    try:
        got = json.loads(res.stdout) if res.rc == 0 else None
    except ValueError:
        got = None
    if (
        not isinstance(got, list)
        or len(got) != 3
        or not all(isinstance(x, str) and x for x in got[:2])
        or not (got[2] is None or isinstance(got[2], str))
    ):
        lane.miss(name, "host platform unreadable")
        return frozenset()
    return left_out(text, HostPlatform(*got)) & frozenset(absent)


def read_versions(
    lane: _Lane, name: str, paths: list[str], home: str
) -> dict[str, str | None] | None:
    """Lock path -> installed version (None = absent) for exactly ``paths``, read by the
    owner's node. None = no verdict (recorded as a miss)."""
    argv = ["node", "-e", NODE_VERSIONS_SNIPPET, lane.tree.path, json.dumps(sorted(paths))]
    res = lane.call(name, argv, timeout=_T_NODE, home=home)
    if res is None:
        return None
    if res.rc != 0:
        lane.miss(name, f"version read exited {res.rc}: {_short(res.stderr)}")
        return None
    try:
        got = json.loads(res.stdout)
    except ValueError:
        got = None
    if (
        not isinstance(got, dict)
        or set(got) != set(paths)
        or not all(v is None or isinstance(v, str) for v in got.values())
    ):
        lane.miss(name, "version read unreadable")
        return None
    return got


def _restore(lane: _Lane, live: tuple[str, str], baks: tuple[str, str], saved: list[bytes]) -> None:
    """Both manifests back from their backups, in place (cp onto the existing file)."""
    lane.manifest_restored = False  # attempted; True only once both are verified
    good = 0
    for path, bak, want in zip(live, baks, saved, strict=True):
        argv = ["cp", "-p", "--", bak, path]
        res = lane.call("restore_manifest", argv, check=False, note=_LEFT_AT_NEW)
        if res is None:
            continue
        if res.rc != 0:
            lane.step("restore_manifest", False, f"cp {bak} exited {res.rc}; {_LEFT_AT_NEW}")
            continue
        got = lane.read("restore_manifest", path, note=_LEFT_AT_NEW)
        if got is None:
            continue
        if got != want:
            lane.step("restore_manifest", False, f"{path} restore NOT verified; {_LEFT_AT_NEW}")
            continue
        lane.step("restore_manifest", True, f"{path} restore verified; {_LEFT_AT_NEW}")
        good += 1
    lane.manifest_restored = good == len(live)
