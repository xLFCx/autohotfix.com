# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Shared state of one pip lane run: the steps, the facts, and the one way to run a command.

Category rule (decision 0021): a check that could not produce a verdict is recorded with
`miss` (all_checks_ran becomes False); any failed step makes the run fail from the backup on.
"""

from __future__ import annotations

import posixpath

from autohotfix.config.model import Tree
from autohotfix.engine.decide import Decision
from autohotfix.lanes.result import LaneResult, Outcome, Step
from autohotfix.target.runner import Result, Runner, TargetUnreachable

_PIP_QUIET = ("--no-input", "--disable-pip-version-check")
_DRIFT_CAP = 50
_T_SHORT, _T_FP, _T_PLAN, _T_INSTALL, _T_FIND = 60.0, 120.0, 600.0, 1800.0, 600.0
_ROOT_OWNER = "tree owner is root: package work never runs as root (decision 0012)"
_LEFT_AT_NEW = "the venv may be left at the new versions (package rollback is not done here)"


class _Stop(Exception):
    def __init__(self, outcome: Outcome) -> None:
        super().__init__(outcome)
        self.outcome = outcome


def _short(b: bytes, n: int = 200) -> str:
    return b.decode("utf-8", "replace").strip()[-n:]


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


class _Lane:
    def __init__(self, runner: Runner, tree: Tree) -> None:
        self.r = runner
        self.tree = tree
        self.man = posixpath.join(tree.path, tree.manifest)
        self.steps: list[Step] = []
        self.backups: list[str] = []
        self.drift: tuple[str, ...] = ()
        self.incomplete = False  # some check did not produce a verdict
        self.failed = False
        self.marker_sent = False
        # rollback facts (LaneResult I6)
        self.install_sent = False
        self.before: dict[str, str] = {}
        self.after: dict[str, str] | None = None
        self.manifest_restored: bool | None = None
        self.artifacts: dict[str, str] = {}

    # -- bookkeeping
    def step(self, name: str, ok: bool, detail: str) -> None:
        self.steps.append(Step(name, ok, detail))
        if not ok:
            self.failed = True

    def miss(self, name: str, detail: str) -> None:
        """A check that could not produce a verdict."""
        self.incomplete = True
        self.step(name, False, detail)

    def result(self, outcome: Outcome, all_checks: bool, decision: Decision | None) -> LaneResult:
        return LaneResult(
            outcome,
            all_checks,
            decision,
            tuple(self.steps),
            tuple(self.backups),
            self.drift,
            install_sent=self.install_sent,
            before=dict(self.before),
            after=None if self.after is None else dict(self.after),
            manifest_restored=self.manifest_restored,
            artifacts=dict(self.artifacts),
        )

    def call(
        self,
        name: str,
        argv: list[str],
        *,
        owner: bool = True,
        input: bytes | None = None,
        timeout: float = _T_SHORT,
        check: bool = True,
    ) -> Result | None:
        """Run one command; on unreachable/timeout/permission record a failed step, return None.
        For a check (check=True) that failure also means the check produced no verdict."""
        fail = self.miss if check else (lambda n, d: self.step(n, False, d))
        try:
            res = self.r.run(
                argv, as_user=self.tree.owner if owner else None, input=input, timeout=timeout
            )
        except TargetUnreachable as e:
            fail(name, f"target unreachable: {e.stderr.strip()[-200:]}")
            return None
        except PermissionError as e:
            fail(name, f"cannot run as owner: {e}")
            return None
        if res.timed_out:
            fail(name, "timed out (may have partly run)")
            return None
        if res.overflow:
            fail(name, "output larger than the cap")
            return None
        return res

    def owner_ok(self) -> bool:
        """0012: package work never runs as root. A literal `root` is refused with no runner
        call; any other name is resolved to its uid on the target (`id -u`, as the SSH user,
        the run's first command) and uid 0 is refused too. False = a recorded did_not_run
        miss: the owner is root or could not be resolved. Never raises."""
        owner = self.tree.owner
        if owner == "root":
            self.miss("owner", _ROOT_OWNER)
            return False
        uid: str | None = None
        try:
            res = self.r.run(["id", "-u", "--", owner], as_user=None, timeout=_T_SHORT)
            if not res.timed_out and not res.overflow and res.rc == 0:
                uid = res.stdout.decode("ascii").strip()
        except Exception:  # noqa: BLE001 - unreachable, refused or anything else: unresolved
            uid = None
        if uid is None or not uid.isdigit():  # ASCII-only here, so isdigit means 0-9
            self.miss("owner", f"cannot resolve tree owner {owner}")
            return False
        if int(uid) == 0:
            self.miss("owner", _ROOT_OWNER)
            return False
        return True

    def read(self, name: str, path: str) -> bytes | None:
        res = self.call(name, ["cat", "--", path])
        if res is None:
            return None
        if res.rc != 0:
            self.miss(name, f"cat exited {res.rc}: {_short(res.stderr)}")
            return None
        return res.stdout
