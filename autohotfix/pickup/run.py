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
from dataclasses import dataclass, replace
from typing import Literal

from autohotfix.config.model import Health, Unit
from autohotfix.lanes.result import Step
from autohotfix.pickup.probe import ProbeFailed, UnitState, check_health, probe_unit
from autohotfix.target.runner import Runner, TargetUnreachable
from autohotfix.versions.pep440 import normalize_name

Action = Literal["graceful", "reload", "restart", "drain", "none"]

_PYTHON_RE = re.compile(r"python(3(\.\d+t?)?)?")
_ENV_ASSIGN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.DOTALL)
# Interpreter options whose value is the NEXT argument (so it is not the script path).
_PY_OPT_WITH_VALUE = frozenset({"-W", "-X", "--check-hash-based-pycs"})
# env(1) options that can be skipped to reach the command (final review M5).
_ENV_FLAGS = frozenset({"-i", "--ignore-environment", "-"})
_ENV_OPT_WITH_VALUE = frozenset({"-u", "--unset", "-C", "--chdir"})
_ENV_SHORT_WITH_VALUE = frozenset({"-u", "-C"})
_ENV_LONG_EQ = ("--unset=", "--chdir=")
_CMD_TIMEOUT = 120.0
_SYSTEMCTL_TIMEOUT = 60.0
_VERIFY_DEADLINE = 30.0
_ACTION_STEPS = frozenset({"graceful", "reload", "restart", "drain kill", "start"})
_EVERY = 1.0
# After the first all-good probe of an acted unit, wait this long and probe again: a worker
# that dies a second after start must not pass (decision 0019).
SETTLE_S = 5.0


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
    unit: str  # the unit this result is about ("" only for "no units configured")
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


def _after_env(argv: list[str]) -> list[str] | None:
    """The command after ``env``'s own options and ``VAR=val`` arguments, or None when it
    cannot be told: ``-S``/``--split-string`` (env re-splits a string: unsupported), an
    option missing its value, or an option this parser does not know.

    Like env(1): options first (up to ``--`` or the first non-option), then assignments,
    then the command."""
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            i += 1
            break
        if arg in _ENV_FLAGS:
            i += 1
        elif arg in _ENV_OPT_WITH_VALUE:
            if i + 1 >= len(argv):
                return None
            i += 2
        elif arg.startswith(_ENV_LONG_EQ) or (arg[:2] in _ENV_SHORT_WITH_VALUE and len(arg) > 2):
            i += 1  # --unset=NAME, --chdir=DIR, -uNAME, -CDIR
        elif arg.startswith("-"):
            return None  # -S/--split-string, or an option we do not know
        else:
            break
    while i < len(argv) and _ENV_ASSIGN_RE.fullmatch(argv[i]):
        i += 1
    rest = argv[i:]
    if rest and rest[0].startswith("-"):
        return None  # env would run a command literally named like an option
    return rest


def _server_package(exec_argv: tuple[str, ...]) -> str | None:
    """The normalised package name of the unit's server program, if it can be told.

    A leading ``env``, its options (``-i``, ``-u NAME``, ``-C DIR`` and their long forms)
    and its ``VAR=val`` arguments are skipped; ``env -S`` makes it unknown (None). For a Python
    interpreter (python, python3, python3.N, python3.Nt) the server is the top-level module after
    ``-m``, or else the basename of the script (``.py`` dropped); interpreter options are
    scanned only up to the first argument that is not an option.
    """
    argv = list(exec_argv)
    if argv and posixpath.basename(argv[0]) == "env":
        rest = _after_env(argv[1:])
        if rest is None:
            return None
        argv = rest
    if not argv:
        return None
    name = posixpath.basename(argv[0])
    if _PYTHON_RE.fullmatch(name):
        found = None
        i = 1
        while i < len(argv):
            arg = argv[i]
            if arg == "-m":
                found = argv[i + 1].split(".", 1)[0] if i + 1 < len(argv) else None
                break
            if arg.startswith("-m") and not arg.startswith("--"):
                found = arg[2:].split(".", 1)[0]
                break
            if arg == "-c" or (arg.startswith("-c") and not arg.startswith("--")):
                return None
            if arg in _PY_OPT_WITH_VALUE:
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            script = posixpath.basename(arg)
            found = script.removesuffix(".py")
            break
        if not found:
            return None
        name = found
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
    if state.active in ("inactive", "failed"):
        # Final review I4: a reload of a stopped unit fails, a restart starts a unit someone
        # stopped on purpose. It runs no code from the tree, so there is nothing to pick up
        # (and verify does not require it to be active: it was not serving).
        return PickupPlan(name, "none", None, None, None, "unit not running: nothing to pick up")
    if state.active != "active":
        # A unit that is settling (decision 0019): acting now races systemd's own transition.
        raise PickupRefused(name, f"{name} is {state.active}: refused until it settles")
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

    def __init__(self, step: Step, recorded: bool = False) -> None:
        super().__init__(step.detail)
        self.step = step
        # True when the step is already in the caller's step list.
        self.recorded = recorded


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
    steps: list[Step],
    sleep: Callable[[float], None],
    clock: Callable[[], float],
) -> None:
    """Appends to ``steps`` as it goes. Once the kill was sent, ``systemctl start`` is
    ALWAYS attempted, so a unit without Restart=always is never left down by an abort."""
    unit = plan.unit
    kill = ["systemctl", "kill", "--kill-whom=main", "--signal=SIGTERM", "--", unit]
    start_argv = ["systemctl", "start", "--", unit]
    try:
        step = _send(runner, "drain kill", kill, _SYSTEMCTL_TIMEOUT)
    except _Abort as e:
        # The kill may have partly run: still try to start (a no-op if it is running).
        steps.append(e.step)
        try:
            steps.append(_send(runner, "start", start_argv, _SYSTEMCTL_TIMEOUT))
        except _Abort as e2:
            steps.append(e2.step)
        raise _Abort(e.step, recorded=True) from e
    steps.append(step)
    if not step.ok:
        return  # the kill was refused: nothing was stopped, nothing to start
    secs = float(plan.secs or 0)
    t0 = clock()
    failed_probes = 0
    last_err = ""
    while True:
        try:
            st = probe_unit(runner, unit)
        except Exception as e:  # noqa: BLE001 - a failed wait probe is recorded, not fatal
            failed_probes += 1
            last_err = e.reason if isinstance(e, ProbeFailed) else type(e).__name__
            st = None
        note = f" ({failed_probes} probe(s) could not run: {last_err})" if failed_probes else ""
        if st is not None and (st.active != "active" or st.main_pid != before.main_pid):
            steps.append(Step("drain wait", True, f"old process gone ({st.active}){note}"))
            break
        if clock() - t0 + _EVERY > secs:
            what = "still running" if st is not None else "not seen gone"
            steps.append(Step("drain wait", False, f"old process {what} after {secs:g}s{note}"))
            break
        sleep(_EVERY)
    steps.append(_send(runner, "start", start_argv, _SYSTEMCTL_TIMEOUT))


def _settle(
    runner: Runner,
    unit: str,
    first: UnitState,
    before: UnitState,
    want_ports: bool,
    sleep: Callable[[float], None],
) -> Step:
    sleep(SETTLE_S)
    st = _probe(runner, unit)
    problems: list[str] = []
    if st.active != "active":
        problems.append(f"ActiveState={st.active}")
    elif st.main_pid != first.main_pid:
        problems.append(f"MainPID changed {first.main_pid} -> {st.main_pid}")
    if want_ports and st.active == "active":
        if not st.ports_known:
            raise _Abort(Step("ports", False, "could not run: listener owners unknown"))
        missing = sorted(before.ports - st.ports)
        if missing:
            problems.append("ports not listening: " + ",".join(map(str, missing)))
    if problems:
        return Step("unit", False, f"unit did not stay up {SETTLE_S:g}s: " + "; ".join(problems))
    return Step("unit", True, f"active, MainPID {st.main_pid}, stable {SETTLE_S:g}s")


def _verify(
    runner: Runner,
    plan: PickupPlan,
    before: UnitState,
    health: tuple[Health, ...],
    sleep: Callable[[float], None],
    clock: Callable[[], float],
    acted: bool,
    check_ports: bool = False,
    no_port_check: bool = False,
) -> tuple[list[Step], bool]:
    """Returns (steps, all_checks_ran). Raises _Abort when a probe cannot run.

    Listeners are required back after an action, and also for a `none` plan when
    ``check_ports`` is set (the rollback's verify of a unit that did not act)."""
    if plan.action == "none" and before.active != "active":
        return [Step("verify", True, "unit was not active before; nothing to check")], True
    new_proc = plan.action in ("restart", "drain")
    want_ports = (plan.action != "none" or check_ports) and not no_port_check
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
            steps.append(
                _settle(runner, plan.unit, st, before, want_ports, sleep)
                if acted
                else Step("unit", True, f"active, MainPID {st.main_pid}")
            )
            break
        if st.active == "failed" or clock() - start + _EVERY > _VERIFY_DEADLINE:
            steps.append(Step("unit", False, "; ".join(problems)))
            break
        sleep(_EVERY)
    for h in health:
        step, h_ran = check_health(runner, h, sleep=sleep, clock=clock)
        ran = ran and h_ran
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
    check_ports: bool = False,
    ports: tuple[int, ...] | None = None,
) -> PickupResult:
    """Precheck, act, verify. Never raises.

    ``ports``: the unit's allowlist (None = the pre-change listeners, () = no port check).
    ``check_ports``: a `none` plan also requires ``before.ports`` to be listening (used by
    the rollback's verify-only path; an action always requires them).

    - precheck rc != 0: ok=False, acted=False, all_checks_ran=True (decision 0016: a
      determined refusal; nothing was sent).
    - precheck unreachable / timed out / error, or a restart/drain plan with no precheck:
      ok=False, acted=False, all_checks_ran=False.
    - an action command rc != 0: ok=False, acted=True, all_checks_ran=False (verify was not
      run). The caller tells these apart by ``acted`` and ``all_checks_ran``.
    - anything that could not run after the action was sent: ok=False, acted=True,
      all_checks_ran=False.
    """
    steps: list[Step] = []
    if ports is not None:  # the unit's allowlist replaces the pre-change listeners
        before = replace(before, ports=frozenset(ports))
    if plan.action in ("restart", "drain") and plan.precheck is None:
        steps.append(Step("precheck", False, f"{plan.unit} has no precheck (decision 0016)"))
        return PickupResult(plan.unit, False, False, False, tuple(steps))
    # 1. precheck, as the tree owner. Nothing has been sent yet.
    if plan.precheck is not None:
        try:
            res = runner.run(list(plan.precheck), as_user=owner, timeout=_CMD_TIMEOUT)
        except TargetUnreachable:
            steps.append(Step("precheck", False, "could not run: unreachable"))
            return PickupResult(plan.unit, False, False, False, tuple(steps))
        except Exception as e:  # noqa: BLE001 - never raise; report did-not-run
            steps.append(Step("precheck", False, f"could not run: {type(e).__name__}"))
            return PickupResult(plan.unit, False, False, False, tuple(steps))
        if res.timed_out:
            steps.append(Step("precheck", False, "could not run: timed out"))
            return PickupResult(plan.unit, False, False, False, tuple(steps))
        if res.rc != 0:
            err = res.stderr.decode("utf-8", "replace").strip()[:200]
            steps.append(Step("precheck", False, f"rc {res.rc}: {err} (decision 0016)"))
            return PickupResult(plan.unit, False, True, False, tuple(steps))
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
            _drain(runner, plan, before, steps, sleep, clock)
        if any(not s.ok for s in steps if s.name in _ACTION_STEPS):
            # A command of the action itself failed: verify was not run. (A drain whose
            # old process outlived `secs` is not this: verify runs and names it.)
            return PickupResult(plan.unit, False, False, acted, tuple(steps))
        # 3. verify (decision 0019).
        # ports == () is the operator saying "no port check": ports_known is then irrelevant.
        vsteps, ran = _verify(
            runner,
            plan,
            before,
            health,
            sleep,
            clock,
            acted,
            check_ports,
            no_port_check=ports == (),
        )
        steps.extend(vsteps)
    except _Abort as e:
        if not e.recorded:
            steps.append(e.step)
        return PickupResult(plan.unit, False, False, acted, tuple(steps))
    except Exception as e:  # noqa: BLE001 - never raise; report did-not-run
        steps.append(Step(plan.action, False, f"unexpected error: {type(e).__name__}"))
        return PickupResult(plan.unit, False, False, acted, tuple(steps))
    return PickupResult(plan.unit, all(s.ok for s in steps) and ran, ran, acted, tuple(steps))
