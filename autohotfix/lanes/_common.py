# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Shared state of one lane run (any lane): the steps, the facts, the one way to run a
command, the owner check (0012), the root-drift check and the marker cleanup.

Category rule (decision 0021): a check that could not produce a verdict is recorded with
`miss` (all_checks_ran becomes False); any failed step makes the run fail from the backup on.
"""

from __future__ import annotations

import posixpath
import re

from autohotfix.config.model import Tree
from autohotfix.engine.decide import Decision
from autohotfix.lanes.result import LaneResult, Outcome, Step
from autohotfix.target.runner import Result, Runner, TargetUnreachable

_DRIFT_CAP = 50
_T_SHORT, _T_FIND = 60.0, 600.0
# The run tag names backups and the marker; the CLI checks --tag with the same rule.
TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,40}")
_ROOT_OWNER = "tree owner is root: package work never runs as root (decision 0012)"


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
        self.write_sent = False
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
            write_sent=self.write_sent,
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
        note: str = "",
        home: str | None = None,
    ) -> Result | None:
        """Run one command; on unreachable/timeout/permission record a failed step, return None.
        For a check (check=True) that failure also means the check produced no verdict.
        ``note`` is appended to the detail of that failed step. ``home`` (npm lane) is passed
        to the runner only when given."""
        record = self.miss if check else (lambda n, d: self.step(n, False, d))

        def fail(n: str, d: str) -> None:
            record(n, f"{d}; {note}" if note else d)

        extra = {} if home is None else {"home": home}
        try:
            res = self.r.run(
                argv,
                as_user=self.tree.owner if owner else None,
                input=input,
                timeout=timeout,
                **extra,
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

    def read(self, name: str, path: str, note: str = "") -> bytes | None:
        res = self.call(name, ["cat", "--", path], note=note)
        if res is None:
            return None
        if res.rc != 0:
            detail = f"cat exited {res.rc}: {_short(res.stderr)}"
            self.miss(name, f"{detail}; {note}" if note else detail)
            return None
        return res.stdout

    def root_drift(self, marker: str) -> None:
        """Root-owned paths in the tree modified since ``marker`` (decision 0012)."""
        argv = ["find", self.tree.path, "-xdev", "-newer", marker, "-user", "root", "-print0"]
        res = self.call("root_drift", argv, owner=False, timeout=_T_FIND)
        if res is None:
            return
        paths = [p.decode("utf-8", "replace") for p in res.stdout.split(b"\0") if p]
        self.drift = tuple(paths[:_DRIFT_CAP])
        if res.rc != 0:
            self.miss("root_drift", f"find exited {res.rc}: {_short(res.stderr)}")
            return
        if paths:
            shown = f" (showing {_DRIFT_CAP})" if len(paths) > _DRIFT_CAP else ""
            self.step(
                "root_drift",
                False,
                f"{len(paths)} root-owned paths modified since the marker{shown}",
            )
        else:
            self.step("root_drift", True, "none")

    def cleanup(self, marker: str) -> None:
        """Best effort: recorded, but never changes the outcome or all_checks_ran."""
        try:
            res = self.r.run(["rm", "-f", "--", marker], as_user=self.tree.owner, timeout=_T_SHORT)
        except Exception as e:  # noqa: BLE001 - best effort: only recorded
            self.steps.append(Step("marker_cleanup", False, f"marker left behind: {_exc(e)}"))
            return
        good = not res.timed_out and res.rc == 0
        detail = "removed" if good else f"marker may be left behind: {marker}"
        self.steps.append(Step("marker_cleanup", good, detail))
