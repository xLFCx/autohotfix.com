# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Plan and run the pickup of an installed update in a systemd unit.

Decision 0018 picks HOW: the unit's own graceful command or a reload where it has one, a
drain, or a restart. A graceful reload or a plain reload keeps the running server program,
so when the server's own package changed the pickup becomes a restart. Decision 0016: a
restart or drain is preceded by the app's precheck, run as the tree owner; a failed
precheck means nothing is restarted. Decision 0019: verify the unit is active, a new process
when one was intended, its listeners are back and every health URL passes.

Every command is an argv list; unit names follow ``--`` (decision 0043). A check that could
not run is reported as all_checks_ran=False, never as a pass (decisions 0020, 0021).
run_pickup never raises.
"""

from __future__ import annotations

import posixpath
import re
import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from autohotfix.config.model import Health, Unit
from autohotfix.lanes.result import Step
from autohotfix.pickup.probe import ProbeFailed, UnitState, check_health, probe_unit
from autohotfix.target.runner import Runner, TargetUnreachable
from autohotfix.versions.pep440 import normalize_name

Action = Literal["graceful", "reload", "restart", "drain", "none"]

_PYTHON_RE = re.compile(r"python(3(\.\d+)?)?")
_CMD_TIMEOUT = 120.0
_SYSTEMCTL_TIMEOUT = 60.0
_VERIFY_DEADLINE = 30.0
_ACTION_STEPS = frozenset({"graceful", "reload", "restart", "drain kill", "start"})
_EVERY = 1.0


class PickupRefused(Exception):
    """The unit's pickup cannot be planned safely; nothing was run."""

    def __init__(self, unit: str, reason: str) -> None:
        super().__init__(f"{unit}: {reason}")
        self.unit = unit
        self.reason = reason


@dataclass(frozen=True)
class PickupPlan:
    unit: str
    action: Action
    cmd: tuple[str, ...] | None
    secs: int | None
    precheck: tuple[str, ...] | None
    reason: str


@dataclass(frozen=True)
class PickupResult:
    ok: bool
    all_checks_ran: bool
    acted: bool
    steps: tuple[Step, ...]


def _split(unit: str, what: str, text: str) -> tuple[str, ...]:
    try:
        argv = tuple(shlex.split(text))
    except ValueError as e:
        raise PickupRefused(unit, f"{what} does not split: {e}") from e
    if not argv:
        raise PickupRefused(unit, f"{what} is empty")
    return argv


def _server_package(exec_argv: tuple[str, ...]) -> str | None:
    """The normalised package name of the unit's server program, if it can be told."""
    if not exec_argv:
        return None
    name = posixpath.basename(exec_argv[0])
    if _PYTHON_RE.fullmatch(name):
        module = None
        for i, arg in enumerate(exec_argv[1:], start=1):
            if arg == "-m" and i + 1 < len(exec_argv):
                module = exec_argv[i + 1]
                break
            if arg.startswith("-m") and len(arg) > 2:
                module = arg[2:]
                break
        if module is None:
            return None
        name = module.split(".", 1)[0]
    try:
        return normalize_name(name)
    except ValueError:
        return None


def _normalized(changed: frozenset[str]) -> set[str]:
    out = set()
    for c in changed:
        try:
            out.add(normalize_name(c))
        except ValueError:
            out.add(c)
    return out


def plan_pickup(unit: Unit, state: UnitState, changed: frozenset[str]) -> PickupPlan:
    """Decide how to pick up a change in ``unit``. Pure; raises PickupRefused."""
    name = unit.name
    p = unit.pickup
    if p.kind == "never":
        return PickupPlan(name, "none", None, None, None, "pickup is never for this unit")
    precheck = _split(name, "precheck", unit.precheck) if unit.precheck is not None else None
    action: Action = p.kind
    reason = f"configured pickup {p.kind}"
    if p.kind in ("graceful", "reload"):
        server = _server_package(state.exec_argv)
        if server is not None and server in _normalized(changed):
            what = "graceful reload" if p.kind == "graceful" else "reload"
            action = "restart"
            reason = (
                f"server package {server} changed: a {what} would keep the old server "
                "(decision 0018)"
            )
    if action in ("restart", "drain") and precheck is None:
        raise PickupRefused(name, f"{name} has no precheck (decision 0016)")
    if action == "graceful":
        if p.cmd is None:
            raise PickupRefused(name, "graceful pickup has no command")
        return PickupPlan(
            name, "graceful", _split(name, "graceful cmd", p.cmd), None, precheck, reason
        )
    if action == "drain":
        if p.secs is None or p.secs <= 0:
            raise PickupRefused(name, "drain pickup has no positive secs")
        return PickupPlan(name, "drain", None, p.secs, precheck, reason)
    return PickupPlan(name, action, None, None, precheck, reason)


class _Abort(Exception):
    """A step after the action could not run; carries the step that says why."""

    def __init__(self, step: Step) -> None:
        super().__init__(step.detail)
        self.step = step


def _send(runner: Runner, name: str, argv: list[str], timeout: float) -> Step:
    """Run one action command; rc != 0 is a failed step, anything else that is not a clean
    finish raises _Abort (it may have partly run)."""
    try:
        res = runner.run(argv, timeout=timeout)
    except TargetUnreachable as e:
        raise _Abort(Step(name, False, "unreachable: may have partly run")) from e
    if res.timed_out:
        raise _Abort(Step(name, False, "timed out: may have partly run"))
    if res.rc != 0:
        err = res.stderr.decode("utf-8", "replace").strip()[:200]
        return Step(name, False, f"rc {res.rc}: {err}" if err else f"rc {res.rc}")
    return Step(name, True, "rc 0")


def _probe(runner: Runner, unit: str) -> UnitState:
    try:
        return probe_unit(runner, unit)
    except ProbeFailed as e:
        raise _Abort(Step("probe", False, f"could not probe: {e.reason}")) from e


def _drain(
    runner: Runner,
    plan: PickupPlan,
    before: UnitState,
    sleep: Callable[[float], None],
    clock: Callable[[], float],
) -> list[Step]:
    unit = plan.unit
    steps = [
        _send(
            runner,
            "drain kill",
            ["systemctl", "kill", "--kill-whom=main", "--signal=SIGTERM", "--", unit],
            _SYSTEMCTL_TIMEOUT,
        )
    ]
    if not steps[0].ok:
        return steps
    secs = float(plan.secs or 0)
    start = clock()
    while True:
        st = _probe(runner, unit)
        if st.active != "active" or st.main_pid != before.main_pid:
            steps.append(Step("drain wait", True, f"old process gone ({st.active})"))
            break
        if clock() - start + _EVERY > secs:
            steps.append(Step("drain wait", False, f"old process still running after {secs:g}s"))
            break
        sleep(_EVERY)
    steps.append(_send(runner, "start", ["systemctl", "start", "--", unit], _SYSTEMCTL_TIMEOUT))
    return steps


def _verify(
    runner: Runner,
    plan: PickupPlan,
    before: UnitState,
    health: tuple[Health, ...],
    sleep: Callable[[float], None],
    clock: Callable[[], float],
) -> tuple[list[Step], bool]:
    """Returns (steps, all_checks_ran). Raises _Abort when a probe cannot run."""
    if plan.action == "none" and before.active != "active":
        return [Step("verify", True, "unit was not active before; nothing to check")], True
    new_proc = plan.action in ("restart", "drain")
    want_ports = plan.action != "none"
    ran = True
    steps: list[Step] = []
    if want_ports and not before.ports_known:
        ran = False
        steps.append(Step("ports", False, "could not run: listening ports before are unknown"))
    start = clock()
    while True:
        st = _probe(runner, plan.unit)
        problems: list[str] = []
        if st.active != "active":
            problems.append(f"ActiveState={st.active}")
        elif new_proc and not (
            st.main_pid != before.main_pid and st.start_mono > before.start_mono
        ):
            problems.append(f"no new process (MainPID {st.main_pid})")
        if want_ports and st.active == "active":
            if not st.ports_known:
                raise _Abort(Step("ports", False, "could not run: listener owners unknown"))
            missing = sorted(before.ports - st.ports)
            if missing:
                problems.append("ports not listening: " + ",".join(map(str, missing)))
        if not problems:
            steps.append(Step("unit", True, f"active, MainPID {st.main_pid}"))
            break
        if clock() - start + _EVERY > _VERIFY_DEADLINE:
            steps.append(Step("unit", False, "; ".join(problems)))
            break
        sleep(_EVERY)
    for h in health:
        step = check_health(runner, h, sleep=sleep, clock=clock)
        if step.detail == "unreachable":
            ran = False
        steps.append(step)
    return steps, ran


def run_pickup(
    runner: Runner,
    plan: PickupPlan,
    owner: str,
    before: UnitState,
    health: tuple[Health, ...],
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> PickupResult:
    steps: list[Step] = []
    # 1. precheck, as the tree owner. Nothing has been sent yet.
    if plan.precheck is not None:
        try:
            res = runner.run(list(plan.precheck), as_user=owner, timeout=_CMD_TIMEOUT)
        except TargetUnreachable:
            steps.append(Step("precheck", False, "could not run: unreachable"))
            return PickupResult(False, False, False, tuple(steps))
        except Exception as e:  # noqa: BLE001 - never raise; report did-not-run
            steps.append(Step("precheck", False, f"could not run: {type(e).__name__}"))
            return PickupResult(False, False, False, tuple(steps))
        if res.timed_out:
            steps.append(Step("precheck", False, "could not run: timed out"))
            return PickupResult(False, False, False, tuple(steps))
        if res.rc != 0:
            err = res.stderr.decode("utf-8", "replace").strip()[:200]
            steps.append(Step("precheck", False, f"rc {res.rc}: {err} (decision 0016)"))
            return PickupResult(False, True, False, tuple(steps))
        steps.append(Step("precheck", True, "rc 0"))
    # 2. the action, as the SSH user. From here on acted=True (it may have partly run).
    acted = plan.action != "none"
    try:
        unit = plan.unit
        if plan.action == "graceful":
            steps.append(_send(runner, "graceful", list(plan.cmd or ()), _CMD_TIMEOUT))
        elif plan.action == "reload":
            argv = ["systemctl", "reload", "--", unit]
            steps.append(_send(runner, "reload", argv, _SYSTEMCTL_TIMEOUT))
        elif plan.action == "restart":
            argv = ["systemctl", "restart", "--", unit]
            steps.append(_send(runner, "restart", argv, _SYSTEMCTL_TIMEOUT))
        elif plan.action == "drain":
            steps.extend(_drain(runner, plan, before, sleep, clock))
        if any(not s.ok for s in steps if s.name in _ACTION_STEPS):
            # A command of the action itself failed: verify was not run. (A drain whose
            # old process outlived `secs` is not this: verify runs and names it.)
            return PickupResult(False, False, acted, tuple(steps))
        # 3. verify (decision 0019).
        vsteps, ran = _verify(runner, plan, before, health, sleep, clock)
        steps.extend(vsteps)
    except _Abort as e:
        steps.append(e.step)
        return PickupResult(False, False, acted, tuple(steps))
    except Exception as e:  # noqa: BLE001 - never raise; report did-not-run
        steps.append(Step(plan.action, False, f"unexpected error: {type(e).__name__}"))
        return PickupResult(False, False, acted, tuple(steps))
    return PickupResult(all(s.ok for s in steps) and ran, ran, acted, tuple(steps))
