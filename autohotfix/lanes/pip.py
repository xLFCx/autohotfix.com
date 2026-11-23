# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip lane: preview -> decide -> backup -> install as the owner -> re-read -> pin sync.

Category rule (decision 0021): until a write is SENT, any failure is did_not_run. From the
backup on, anything may have been written, so every failure is `failed` and never
did_not_run. `all_checks_ran` is True only when every check the path needed produced a
verdict. Package rollback is not done here: a failed run may leave the venv at new versions.

A refused pin sync (PinSyncRefused) or a non-UTF-8 manifest fails the run but keeps
all_checks_ran True: nothing was written to the manifest, so the manifest re-read and
pin_verify do not apply. An unexpected exception never escapes: did_not_run before the
backup is sent, failed (all_checks_ran False, marker removal attempted) from then on.
"""

from __future__ import annotations

import hashlib
import posixpath
import re
from dataclasses import dataclass
from datetime import UTC, datetime

from autohotfix.config.model import Tree
from autohotfix.engine.decide import Change, Decision, Row, Waivers, decide
from autohotfix.lanes._pipparse import (
    Fingerprint,
    no_wheel,
    parse_artifacts,
    parse_fingerprint,
    parse_report,
    pin_check,
    requirements,
    same_version,
    verify_install,
)
from autohotfix.lanes._snippets import FINGERPRINT_SNIPPET
from autohotfix.lanes.pins import PinSyncRefused, sync_requirements
from autohotfix.lanes.result import LaneResult, Outcome, Step
from autohotfix.registry import Fetcher, FetchError, LookupFailed, ReleaseInfo, pypi_release
from autohotfix.target.runner import Result, Runner, TargetUnreachable
from autohotfix.versions import normalize_name

__all__ = ["FINGERPRINT_SNIPPET", "PlanFailed", "apply_pip", "plan_pip", "preview_pip"]

_TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,40}")
_PIP_QUIET = ("--no-input", "--disable-pip-version-check")
_DRIFT_CAP = 50
_T_SHORT, _T_FP, _T_PLAN, _T_INSTALL, _T_FIND = 60.0, 120.0, 600.0, 1800.0, 600.0
_ROOT_OWNER = "tree owner is root: package work never runs as root (decision 0012)"
_LEFT_AT_NEW = "the venv may be left at the new versions (package rollback is not done here)"


class PlanFailed(Exception):
    """plan_pip could not produce a trustworthy plan; `.result` says why and how."""

    def __init__(self, result: LaneResult) -> None:
        super().__init__(result.steps[-1].detail if result.steps else result.outcome)
        self.result = result


class _Stop(Exception):
    def __init__(self, outcome: Outcome) -> None:
        super().__init__(outcome)
        self.outcome = outcome


@dataclass(frozen=True)
class _Plan:
    py: str
    before: Fingerprint
    changes: tuple[Change, ...]


def _short(b: bytes, n: int = 200) -> str:
    return b.decode("utf-8", "replace").strip()[-n:]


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
        return res

    def fingerprint(self, name: str, py: str) -> Fingerprint | None:
        res = self.call(name, [py, "-I", "-c", FINGERPRINT_SNIPPET, self.man], timeout=_T_FP)
        if res is None:
            return None
        if res.rc != 0:
            self.miss(name, f"fingerprint exited {res.rc}: {_short(res.stderr)}")
            return None
        try:
            return parse_fingerprint(res.stdout)
        except ValueError as e:
            self.miss(name, f"fingerprint unreadable: {e}")
            return None

    def read(self, name: str, path: str) -> bytes | None:
        res = self.call(name, ["cat", "--", path])
        if res is None:
            return None
        if res.rc != 0:
            self.miss(name, f"cat exited {res.rc}: {_short(res.stderr)}")
            return None
        return res.stdout

    # -- phase 1: preview (nothing written; every failure is did_not_run except 0015)
    def plan(self, row: Row) -> _Plan:
        py = self._venv()
        reqs = requirements(row)
        if reqs is None:
            self.miss("plan", "unparseable name or version in the row")
            raise _Stop("did_not_run")
        before = self.fingerprint("fingerprint_before", py)
        if before is None:
            raise _Stop("did_not_run")
        self.before = before.versions()
        self.step("fingerprint_before", True, f"manifest sha256 {before.sha256[:12]}")
        argv = [py, "-I", "-m", "pip", "install", "--dry-run", "--quiet", "--only-binary=:all:"]
        argv += ["--report", "-", *_PIP_QUIET]
        res = self.call("plan", [*argv, *reqs], timeout=_T_PLAN)
        if res is None:
            raise _Stop("did_not_run")
        if res.rc != 0:
            nowheel = no_wheel(res.stderr, reqs)
            if b"--report" in res.stderr:
                self.miss("plan", "pip too old for --report")
            elif nowheel is not None:
                self.miss(
                    "plan",
                    f"no wheel, or no such version reachable, for {nowheel} "
                    "(source builds are not allowed)",
                )
            else:
                self.miss("plan", f"pip dry run exited {res.rc}: {_short(res.stderr)}")
            raise _Stop("did_not_run")
        try:
            items = parse_report(res.stdout)
            self.artifacts = parse_artifacts(res.stdout)
            installed = before.versions()
            changes = tuple(
                Change(normalize_name(n), installed.get(normalize_name(n)), v) for n, v in items
            )
            # pip omits a requirement that is already satisfied: report it as a no-op change.
            listed = {c.name for c in changes}
            for n, v in row.named:
                key, have = normalize_name(n), installed.get(normalize_name(n))
                if key not in listed and have is not None and same_version(have, v):
                    changes += (Change(key, have, v),)
        except ValueError as e:
            self.miss("plan", f"pip report unreadable: {e}")
            raise _Stop("did_not_run") from e
        self.step("plan", True, ", ".join(f"{c.name} {c.old} -> {c.new}" for c in changes) or "-")
        after = self.fingerprint("fingerprint_after_plan", py)
        if after is None:
            raise _Stop("did_not_run")
        if after != before:
            # 0015: the preview wrote something. That is a write, so never did_not_run.
            self.step("fingerprint_after_plan", False, "preview changed the target")
            raise _Stop("failed")
        self.step("fingerprint_after_plan", True, "unchanged")
        return _Plan(py, before, changes)

    def _venv(self) -> str:
        for d in ("venv", ".venv"):
            py = posixpath.join(self.tree.path, d, "bin", "python")
            res = self.call("venv", ["test", "-x", py])
            if res is None:
                raise _Stop("did_not_run")
            if res.rc == 0:
                self.step("venv", True, py)
                return py
            if res.rc != 1:
                self.miss("venv", f"venv probe failed (rc {res.rc})")
                raise _Stop("did_not_run")
        self.miss("venv", "no venv")
        raise _Stop("did_not_run")

    # -- phase 2: write. Every failure from here on is `failed`.
    def write(self, plan: _Plan, decision: Decision, now: datetime, tag: str) -> LaneResult:
        bak = f"{self.man}.bak.{now.astimezone(UTC):%Y%m%d}-{tag}"
        marker = posixpath.join(self.tree.path, f".autohotfix-marker-{tag}")
        try:
            return self._write(plan, decision, bak, marker)
        except Exception as e:  # noqa: BLE001 - never escape once a write may have happened
            self.incomplete = True
            self.step("unexpected_error", False, _exc(e))
            if self.marker_sent:
                self._cleanup(marker)
            outcome: Outcome = "failed" if self.backups else "did_not_run"
            return self.result(outcome, False, decision)

    def _write(self, plan: _Plan, decision: Decision, bak: str, marker: str) -> LaneResult:
        def stop() -> LaneResult:
            return self.result("failed", False, decision)

        res = self.call("backup_check", ["test", "-e", bak])
        if res is None:
            return self.result("did_not_run", False, decision)  # nothing written yet
        if res.rc == 0:
            # 0014: never overwrite a backup. Nothing written and the check gave a verdict.
            self.step("backup_check", False, f"backup {bak} already exists")
            return self.result("did_not_run", True, decision)
        if res.rc != 1:
            self.miss("backup_check", f"test -e exited {res.rc}: {_short(res.stderr)}")
            return self.result("did_not_run", False, decision)
        self.step("backup_check", True, "free")
        self.backups.append(bak)  # from here a backup file may exist
        res = self.call("backup", ["cp", "-p", "--", self.man, bak], check=False)
        if res is None:
            return stop()
        if res.rc != 0:
            self.step("backup", False, f"cp exited {res.rc}: {_short(res.stderr)}")
            return stop()
        self.step("backup", True, bak)
        bak_bytes = self.read("backup_verify", bak)
        if bak_bytes is None:
            return stop()
        if hashlib.sha256(bak_bytes).hexdigest() != plan.before.sha256:
            self.step("backup_verify", False, "backup content differs from the manifest")
            return stop()
        self.step("backup_verify", True, "matches the manifest")
        self.marker_sent = True
        res = self.call("marker", ["touch", "--", marker], check=False)
        if res is None or res.rc != 0:
            if res is not None:
                self.step("marker", False, f"touch exited {res.rc}: {_short(res.stderr)}")
            self._cleanup(marker)
            return stop()
        self.step("marker", True, marker)

        ok = self._install(plan, decision)
        if ok:
            ok = self._pin_sync(decision, bak, bak_bytes)
        else:
            self._restore(bak, bak_bytes)
        self._root_drift(marker)
        self._cleanup(marker)
        if self.failed:
            return self.result("failed", not self.incomplete, decision)
        return self.result("passed", not self.incomplete, decision)

    def _install(self, plan: _Plan, decision: Decision) -> bool:
        reqs = [f"{c.name}=={c.new}" for c in decision.changes]
        argv = [plan.py, "-I", "-m", "pip", "install", "--no-deps", "--only-binary=:all:"]
        argv += _PIP_QUIET
        self.install_sent = True  # from here the install may have run, whatever comes back
        res = self.call("install", [*argv, *reqs], timeout=_T_INSTALL, check=False)
        sent_ok = res is not None and res.rc == 0
        if res is not None:
            detail = " ".join(reqs) if res.rc == 0 else f"pip exited {res.rc}: {_short(res.stderr)}"
            self.step("install", res.rc == 0, detail)
        after = self.fingerprint("verify_install", plan.py)
        if after is None:
            return False
        self.after = after.versions()
        problems = verify_install(plan.before, after, decision.changes)
        self.step("verify_install", not problems, "; ".join(problems) or "all at target")
        return sent_ok and not problems

    def _pin_sync(self, decision: Decision, bak: str, bak_bytes: bytes) -> bool:
        raw = self.read("pin_read", self.man)
        if raw is None:
            return False
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self.step("pin_read", False, "manifest is not UTF-8")
            return False
        self.step("pin_read", True, f"{len(raw)} bytes")
        try:
            new_text, changed = sync_requirements(text, {c.name: c.new for c in decision.changes})
        except (PinSyncRefused, ValueError) as e:
            self.step("pin_sync", False, f"pin sync refused: {e}")
            return False
        want = new_text.encode("utf-8")
        if changed:
            res = self.call("pin_write", ["tee", "--", self.man], input=want, check=False)
            if res is None or res.rc != 0:
                if res is not None:
                    self.step("pin_write", False, f"tee exited {res.rc}: {_short(res.stderr)}")
                # What landed was never re-read as written: the manifest checks did not run.
                self.incomplete = True
                self._restore(bak, bak_bytes)
                return False
            self.step("pin_write", True, ", ".join(changed))
        got = self.read("manifest_reread", self.man)
        if got is None:
            return False
        if got != want:
            self.step("manifest_reread", False, "manifest differs from what was written")
            if changed:
                self._restore(bak, bak_bytes)
            return False
        self.step("manifest_reread", True, "as written" if changed else "unchanged")
        return self._pin_verify(new_text, decision.changes)

    def _pin_verify(self, text: str, changes: tuple[Change, ...]) -> bool:
        ok, detail = pin_check(text, changes)
        self.step("pin_verify", ok, detail)
        return ok

    def _restore(self, bak: str, bak_bytes: bytes) -> None:
        self.manifest_restored = False  # attempted; True only once verified below
        res = self.call("restore_manifest", ["cp", "-p", "--", bak, self.man], check=False)
        if res is None:
            self.steps[-1] = Step(
                "restore_manifest", False, f"{self.steps[-1].detail}; {_LEFT_AT_NEW}"
            )
            return
        if res.rc != 0:
            self.step("restore_manifest", False, f"cp exited {res.rc}; {_LEFT_AT_NEW}")
            return
        got = self.read("restore_manifest", self.man)
        if got is None:
            self.steps[-1] = Step(
                "restore_manifest", False, f"{self.steps[-1].detail}; {_LEFT_AT_NEW}"
            )
            return
        if got == bak_bytes:
            self.manifest_restored = True
            self.step("restore_manifest", True, f"restore verified; {_LEFT_AT_NEW}")
        else:
            self.step("restore_manifest", False, f"restore NOT verified; {_LEFT_AT_NEW}")

    def _root_drift(self, marker: str) -> None:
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

    def _cleanup(self, marker: str) -> None:
        """Best effort: recorded, but never changes the outcome or all_checks_ran."""
        try:
            res = self.r.run(["rm", "-f", "--", marker], as_user=self.tree.owner, timeout=_T_SHORT)
        except Exception as e:  # noqa: BLE001 - best effort: only recorded
            self.steps.append(Step("marker_cleanup", False, f"marker left behind: {_exc(e)}"))
            return
        good = not res.timed_out and res.rc == 0
        detail = "removed" if good else f"marker may be left behind: {marker}"
        self.steps.append(Step("marker_cleanup", good, detail))


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _facts(fetcher: Fetcher, changes: tuple[Change, ...]) -> dict:
    facts: dict[tuple[str, str], ReleaseInfo | LookupFailed] = {}
    for c in changes:
        if c.old is not None and same_version(c.old, c.new):
            continue  # a no-op installs nothing; decide needs no facts for it
        try:
            facts[(c.name, c.new)] = pypi_release(fetcher, c.name, c.new)
        except LookupFailed as e:
            facts[(c.name, c.new)] = e
        except FetchError as e:
            facts[(c.name, c.new)] = LookupFailed(c.name, c.new, f"fetch failed: {e.reason}")
    return facts


def _check_args(tree: Tree, row: Row, tag: str | None, now: datetime | None) -> None:
    if tree.kind != "pip":
        raise ValueError(f"not a pip tree: {tree.path}")
    if row.tree != tree.path:
        raise ValueError(f"row is for {row.tree!r}, not {tree.path!r}")
    if tag is not None and (not isinstance(tag, str) or not _TAG_RE.fullmatch(tag)):
        raise ValueError(f"unsafe tag: {tag!r}")
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")


def plan_pip(runner: Runner, tree: Tree, row: Row) -> tuple[Change, ...]:
    """Preview only (0015). Raises PlanFailed (with a LaneResult) when no trustworthy plan."""
    _check_args(tree, row, None, None)
    lane = _Lane(runner, tree)
    try:
        return lane.plan(row).changes
    except _Stop as s:
        raise PlanFailed(lane.result(s.outcome, False, None)) from None
    except Exception as e:  # preview wrote nothing we asked for: did_not_run
        lane.miss("unexpected_error", _exc(e))
        raise PlanFailed(lane.result("did_not_run", False, None)) from e


def _decide_phase(
    lane: _Lane,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    min_age_h: int,
    waivers: Waivers,
) -> tuple[_Plan, Decision] | LaneResult:
    """Preview + registry + decide. Writes nothing. A LaneResult means stop with that result."""
    if lane.tree.owner == "root":
        # 0012: package work never runs as root; refused before any command is sent.
        lane.miss("owner", _ROOT_OWNER)
        return lane.result("did_not_run", False, None)
    try:
        plan = lane.plan(row)
        facts = _facts(fetcher, plan.changes)
        failed = sorted(f"{k[0]}=={k[1]}" for k, v in facts.items() if isinstance(v, LookupFailed))
        lane.step("registry", not failed, "lookup failed: " + ", ".join(failed) if failed else "ok")
        decision = decide(row, plan.changes, facts, now, min_age_h, waivers)
    except _Stop as s:
        return lane.result(s.outcome, False, None)
    except Exception as e:  # noqa: BLE001 - nothing written yet: did_not_run, never escape
        lane.miss("unexpected_error", _exc(e))
        return lane.result("did_not_run", False, None)
    if decision.verdict != "apply":
        lane.step("decide", False, f"{decision.verdict}: {decision.reason}")
        # refuse/wait/hold: a complete verdict, nothing attempted (0024).
        return lane.result("did_not_run", decision.verdict != "did_not_run", decision)
    lane.step("decide", True, f"apply: {decision.reason}")
    return plan, decision


def preview_pip(
    runner: Runner,
    tree: Tree,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    min_age_h: int,
    waivers: Waivers,
) -> LaneResult:
    """Everything apply_pip does before its first write, and nothing after: never writes.

    Outcome "passed" means the preview ran and the verdict is `apply`; a wait/refuse/hold is
    did_not_run with all_checks_ran True (as in apply_pip); the decision is always returned.
    """
    _check_args(tree, row, None, now)
    lane = _Lane(runner, tree)
    out = _decide_phase(lane, row, fetcher, now, min_age_h, waivers)
    if isinstance(out, LaneResult):
        return out
    return lane.result("passed", not lane.incomplete, out[1])


def apply_pip(
    runner: Runner,
    tree: Tree,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    min_age_h: int,
    waivers: Waivers,
    tag: str,
) -> LaneResult:
    _check_args(tree, row, tag, now)
    lane = _Lane(runner, tree)
    out = _decide_phase(lane, row, fetcher, now, min_age_h, waivers)
    if isinstance(out, LaneResult):
        return out
    return lane.write(out[0], out[1], now, tag)
