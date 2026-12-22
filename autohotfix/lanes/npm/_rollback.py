# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm rollback (decision 0022): package.json and the lock back from their backups, `npm ci`
on the old lock, then every lock path the change touched read back by outcome (0020).

- Nothing to do when the install was never sent and no manifest write is left unrestored.
  When the manifests may have been written (`write_sent`) and the lane did not prove its own
  restore, they are restored as below, but `npm ci` and the version read are skipped:
  node_modules was never touched (final review I1).
- Unless the lane verified its own restore (`manifest_restored is True`; None or False
  alike restore again), package.json then the lock are restored IN PLACE: `cat` the backup,
  `tee` the live file (same inode and permissions), re-read, byte-compare with the backup.
  A missing backup or an unverified restore skips `npm ci` (it would reinstall the new lock)
  and the rollback is not ok.
- `npm ci` runs as the owner with the owner's home, with the apply's argv and time limit.
- Touched paths: every path in `res.before` (apply records changed and removed paths with
  their old versions) must be back at that version; every added path (a change with no old
  version) must be absent (`null`). An optional package the old lock holds for another platform
  (`_platform`) may be absent, never at another version.

Never raises. `ok` only when proven, so the caller can hold the host (0026). `all_checks_ran`
is False when a command could not run or a check gave no verdict.
"""

from __future__ import annotations

from autohotfix.config.model import Tree
from autohotfix.lanes._common import _exc, _Lane, _short, _Stop
from autohotfix.lanes.npm._consts import _T_CI
from autohotfix.lanes.npm._probe import lock_path, owner_home
from autohotfix.lanes.npm._write import ci_argv, left_note, not_for_host, read_versions
from autohotfix.lanes.result import LaneResult, RollbackResult, Step
from autohotfix.target.runner import Runner


def rollback_npm(runner: Runner, tree: Tree, res: LaneResult) -> RollbackResult:
    lane = _Lane(runner, tree)
    try:
        unrestored = res.write_sent and res.manifest_restored is not True
        if not res.install_sent and not unrestored:
            return RollbackResult(True, True, (Step("rollback", True, "nothing to roll back"),))
        _rollback(lane, res)
    except Exception as e:  # noqa: BLE001 - a rollback never raises; it reports
        lane.miss("unexpected_error", _exc(e))
    return RollbackResult(not lane.failed, not lane.incomplete, tuple(lane.steps))


def _rollback(lane: _Lane, res: LaneResult) -> None:
    if not lane.owner_ok():  # 0012: never as root; recorded as a miss
        return
    if res.manifest_restored is True:
        lane.step("rollback_manifest", True, "already restored and verified by the lane")
    else:
        restored = [_restore(lane, live, res.backups) for live in (lane.man, lock_path(lane))]
        if not all(restored):
            lane.miss("rollback_install", "not run: package.json and the lock are not restored")
            return
    if not res.install_sent:
        lane.step("rollback_install", True, "not needed: the install was never sent")
        return
    try:
        home = owner_home(lane)
    except _Stop:
        return  # recorded by owner_home
    got = lane.call("rollback_install", ci_argv(lane.tree.path), timeout=_T_CI, home=home)
    if got is not None:
        detail = "npm ci" if got.rc == 0 else f"npm ci exited {got.rc}: {_short(got.stderr)}"
        lane.step("rollback_install", got.rc == 0, detail)
    _verify(lane, res, home)  # even after a failed npm ci: say what is installed


def _restore(lane: _Lane, live: str, backups: tuple[str, ...]) -> bool:
    """One file back from its backup, in place, verified byte for byte."""
    baks = [b for b in backups if b.startswith(f"{live}.bak.")]
    if len(baks) != 1:
        lane.step("rollback_manifest", False, f"{live}: backup not found ({len(baks)} candidates)")
        return False
    want = lane.read("rollback_manifest", baks[0])
    if want is None:
        return False
    # tee onto the existing file, never cp/mv over it: keeps its inode and grants.
    got = lane.call("rollback_manifest", ["tee", "--", live], input=want)
    if got is None:
        return False
    if got.rc != 0:
        lane.step("rollback_manifest", False, f"tee {live} exited {got.rc}: {_short(got.stderr)}")
    reread = lane.read("rollback_manifest", live)
    if reread is None:
        return False
    same = reread == want
    lane.step("rollback_manifest", same, f"{live} restore {'verified' if same else 'NOT verified'}")
    return same and got.rc == 0


def _verify(lane: _Lane, res: LaneResult, home: str) -> None:
    changes = res.decision.changes if res.decision is not None else ()
    want: dict[str, str | None] = {c.name: c.old for c in changes if c.old is not None}
    want.update(res.before)  # changed and removed paths, at their pre-change versions
    for c in changes:
        if c.old is None:
            want[c.name] = None  # added by the change: must be gone
    if not want:
        lane.miss("rollback_verify", "no touched lock path to compare to")
        return
    got = read_versions(lane, "rollback_verify", sorted(want), home)
    if got is None:
        return
    absent = [p for p, w in sorted(want.items()) if w is not None and got[p] is None]
    skip: frozenset[str] = frozenset()
    if absent:  # the old lock is back in place: it says what npm leaves out on this host
        lock = lane.read("rollback_verify", lock_path(lane))
        if lock is not None:
            skip = not_for_host(lane, "rollback_verify", absent, lock, home)
    problems = [
        f"{p} is {got[p] or 'absent'}, want {w or 'absent'}"
        for p, w in sorted(want.items())
        if got[p] != w and p not in skip
    ]
    good = "back at the old versions" + left_note(skip)
    lane.step("rollback_verify", not problems, "; ".join(problems)[:500] or good)
