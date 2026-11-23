# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip rollback (decision 0022): the venv back at the exact previous versions, packages the
update added uninstalled, the manifest restored from the backup, each verified by outcome.

Never raises. `ok` is True only when the rollback is proven: a failed or unverifiable step
makes it not ok, so the caller can hold the host (decision 0026). `all_checks_ran` is False
when a command could not run (unreachable, timeout, refused) or a check gave no verdict.
Every step runs even after an earlier one failed: more of the host back is always better.
"""

from __future__ import annotations

from dataclasses import dataclass

from autohotfix.config.model import Tree
from autohotfix.engine.decide import Change
from autohotfix.lanes._pipparse import same_version
from autohotfix.lanes.pip._lane import _PIP_QUIET, _exc, _Lane, _short, _Stop
from autohotfix.lanes.pip._preview import _venv, fingerprint
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.target.runner import Runner

_T_ROLLBACK = 600.0


@dataclass(frozen=True)
class RollbackResult:
    ok: bool
    all_checks_ran: bool
    steps: tuple[Step, ...]


def _real(changes: tuple[Change, ...]) -> list[Change]:
    return [c for c in changes if c.old is None or not same_version(c.old, c.new)]


def rollback_pip(runner: Runner, tree: Tree, res: LaneResult) -> RollbackResult:
    changes = _real(res.decision.changes) if res.decision is not None else []
    if not res.install_sent or not changes:
        return RollbackResult(True, True, (Step("rollback", True, "nothing to roll back"),))
    lane = _Lane(runner, tree)
    try:
        _rollback(lane, res, changes)
    except Exception as e:  # noqa: BLE001 - a rollback never raises; it reports
        lane.miss("unexpected_error", _exc(e))
    return RollbackResult(not lane.failed, not lane.incomplete, tuple(lane.steps))


def _rollback(lane: _Lane, res: LaneResult, changes: list[Change]) -> None:
    try:
        py: str | None = _venv(lane)
    except _Stop:
        py = None  # recorded by the probe; the manifest can still be restored
    if py is not None:
        _packages(lane, py, res, changes)
    _manifest(lane, res)


def _packages(lane: _Lane, py: str, res: LaneResult, changes: list[Change]) -> None:
    olds = sorted((c for c in changes if c.old is not None), key=lambda c: c.name)
    added = sorted(c.name for c in changes if c.old is None)
    if olds:
        argv = [py, "-I", "-m", "pip", "install", "--no-deps", "--only-binary=:all:", *_PIP_QUIET]
        reqs = [f"{c.name}=={c.old}" for c in olds]
        _send(lane, "rollback_install", [*argv, *reqs], " ".join(reqs))
    if added:
        argv = [py, "-I", "-m", "pip", "uninstall", "-y", "--disable-pip-version-check"]
        _send(lane, "rollback_uninstall", [*argv, *added], " ".join(added))
    now = fingerprint(lane, "rollback_verify", py)
    if now is None:
        return
    problems = _compare(res.before, now.versions(), olds, added)
    lane.step("rollback_verify", not problems, "; ".join(problems) or "back at the old versions")


def _send(lane: _Lane, name: str, argv: list[str], what: str) -> None:
    got = lane.call(name, argv, timeout=_T_ROLLBACK)
    if got is not None:
        detail = what if got.rc == 0 else f"pip exited {got.rc}: {_short(got.stderr)}"
        lane.step(name, got.rc == 0, detail)


def _compare(
    before: dict[str, str], now: dict[str, str], olds: list[Change], added: list[str]
) -> list[str]:
    problems: list[str] = []
    for c in olds:
        want = before.get(c.name, c.old)
        have = now.get(c.name)
        if have is None or want is None or not same_version(have, want):
            problems.append(f"{c.name} is {have or 'absent'}, want {want}")
    for n in added:
        if n in now:
            problems.append(f"{n} {now[n]} still installed")
    touched = {c.name for c in olds} | set(added)
    for n in sorted((set(before) | set(now)) - touched):
        b, a = before.get(n), now.get(n)
        if b is None or a is None or not same_version(a, b):
            problems.append(f"{n} also differs: {b or 'absent'} -> {a or 'absent'}")
    return problems


def _manifest(lane: _Lane, res: LaneResult) -> None:
    if res.manifest_restored is True:
        lane.step("rollback_manifest", True, "already restored and verified by the lane")
        return
    prefix = f"{lane.man}.bak."
    baks = [b for b in res.backups if b.startswith(prefix)]
    if len(baks) != 1:
        lane.step("rollback_manifest", False, f"backup not found ({len(baks)} candidates)")
        return
    want = lane.read("rollback_manifest", baks[0])
    if want is None:
        return
    # Written in place (tee), never cp over the manifest: keeps its inode and grants.
    got = lane.call("rollback_manifest", ["tee", "--", lane.man], input=want)
    if got is not None and got.rc != 0:
        lane.step("rollback_manifest", False, f"tee exited {got.rc}: {_short(got.stderr)}")
    reread = lane.read("rollback_manifest", lane.man)
    if reread is None:
        return
    same = reread == want
    lane.step("rollback_manifest", same, "restore verified" if same else "restore NOT verified")
