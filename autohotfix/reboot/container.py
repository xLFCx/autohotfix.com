# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The container restart change (decision 0049 rule 9): one Proxmox LXC guest, lane
`restart_ct`, ledger kind `change_restart_ct` (the caller records it through `settle`).

Order:
1. Precheck, read-only, every failure `did_not_run` before any write: the backend supports
   `restart_ct` and the guest is an lxc (a person restarts anything else: needs_you), the
   identity probe (`stat -c %Z /proc/1`, an int: procfs's time of the first lookup of
   /proc/1 in the container's procfs mount; NOT the init's start time, but in practice a
   new value on every container restart), and the state of every unit to verify
   (`units_before`).
2. `on_write_start` (the net and `change_started`; it returns the NetTaken), then
   `backend.restart_container` (the API reboot and its task). `sent` is True from the moment
   the API call is made: a failure of it leaves the container in an unknown state, so it is
   failed, a host hold and a person (the net is kept; the reason names the revert command).
3. Poll that value every `POLL_S` until it differs from the one before, up to
   `UP_TIMEOUT_S`. Unreachable, a probe that cannot run and the same value keep waiting. At
   the deadline: failed, all_checks_ran false, a hold, the net kept (rule 8).
4. Settle as the reboot change does (same 900 s), then verify the units that were active
   (`verify_boot`'s unit path), `reboot-required` gone and no stale core unit. No kernel
   check: a container shares its node's kernel (the kernel step is dropped from the steps).
   There is no fallback for a container: any failure is failed, a hold, a person decides.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from autohotfix.apt.apply import WriteRefused
from autohotfix.config.model import Config, Host
from autohotfix.engine._run_reboot_plan import RebootNeed
from autohotfix.engine.change import ChangeResult
from autohotfix.hypervisor.base import Backend
from autohotfix.lanes.result import Step
from autohotfix.reboot._state import RebootChange, exc_text
from autohotfix.reboot._verify import units_before, verify_boot
from autohotfix.reboot._wait import POLL_S, UP_TIMEOUT_S, settle
from autohotfix.reboot.fns import RebootFns
from autohotfix.target.runner import Runner

__all__ = ["IDENTITY_ARGV", "KIND", "LANE", "POLL_S", "UP_TIMEOUT_S", "restart_container"]

KIND = "change_restart_ct"
LANE = "restart_ct"
IDENTITY_ARGV = ["stat", "-c", "%Z", "/proc/1"]
_PROBE_S = 30.0
_NET_STEP = "safety net"


def _init_time(runner: Runner) -> int:
    """`stat -c %Z /proc/1`: procfs's first-lookup time of /proc/1 (not the init's start
    time; it changes on every container restart in practice). Raises ValueError (with a
    reason) when the probe cannot run or its answer is not an int."""
    try:
        res = runner.run(list(IDENTITY_ARGV), timeout=_PROBE_S)
    except Exception as e:
        raise ValueError(exc_text(e)) from e
    if res.timed_out or res.overflow or res.rc != 0:
        raise ValueError("timed out" if res.timed_out else f"rc {res.rc}")
    text = res.stdout.decode("utf-8", "replace").strip()
    try:
        return int(text)
    except ValueError:
        raise ValueError(f"not an integer: {text[:40]!r}") from None


def _wait_init(runner, old: int, sleep, clock, deadline: float) -> tuple[int | None, Step]:
    start = clock()
    last = "no answer yet"
    while (left := deadline - clock()) > 0:
        sleep(min(POLL_S, left))
        try:
            now = _init_time(runner)
        except ValueError as e:  # the container is restarting: normal
            last = str(e)[:80]
            continue
        if now != old:
            return now, Step("back up", True, f"new init after {clock() - start:g}s")
        last = "still the old /proc/1 time"
    return None, Step("back up", False, f"no new init within {UP_TIMEOUT_S:g}s (last: {last})")


def restart_container(
    backend: Backend,
    runner: Runner,
    cfg: Config,
    host: Host,
    need: RebootNeed,
    tag: str,
    on_write_start: Callable[[], object],
    fns: RebootFns | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> ChangeResult:
    """Never raises after its first runner call. A need of another kind or host is a
    ValueError before any (a caller error)."""
    if need.kind != "restart_ct" or need.host != host.id:
        raise ValueError(f"not a restart_ct need of {host.id}: {need.kind} for {need.host}")
    c = RebootChange(runner, cfg, host, need, tag, on_write_start, fns or RebootFns(), sleep,
                     clock, lane=LANE)  # fmt: skip
    hv = host.hypervisor
    if hv is None or "restart_ct" not in backend.supports or hv.guest_type != "lxc":
        why = ("no hypervisor connection" if hv is None else
               "this hypervisor cannot restart a container" if "restart_ct" not in backend.supports
               else f"guest {hv.vmid} is not a container")  # fmt: skip
        c.steps.append(Step("container restart", False, why))
        return c.done("did_not_run", True, refused=f"{why}; restart it by hand", needs_you=why)
    try:
        before_init = _init_time(runner)
        c.steps.append(Step("init identity", True, str(before_init)))
        before = units_before(c.fns, runner, host, need)
        c.steps.append(Step("units before", True, f"{len(before)} unit(s) probed"))
    except Exception as e:  # noqa: BLE001 - nothing was sent
        c.steps.append(Step("precheck", False, exc_text(e)))
        return c.done("did_not_run", False, refused=f"precheck: {exc_text(e)}")
    try:
        c.net = on_write_start()
    except WriteRefused as e:
        c.steps.append(Step(_NET_STEP, False, e.why))
        return c.done("did_not_run", True, refused=e.why, before_write=True)
    except Exception as e:  # noqa: BLE001 - no trace of the start: do not write
        why = f"could not record the change start: {exc_text(e)}"
        return c.done("did_not_run", False, refused=why)
    c.sent = True  # from the moment the API call is made
    try:
        backend.restart_container(hv, sleep, clock)
    except Exception as e:  # noqa: BLE001 - the container state is unknown: a person decides
        step = Step("restart container", False, exc_text(e))
        c.steps.append(step)
        return c.done("failed", False, rollback="failed", rsteps=(step,), hold=True)
    c.steps.append(Step("restart container", True, "the API task finished"))
    return _after(c, before_init, before)


def _after(c: RebootChange, before_init: int, before) -> ChangeResult:
    deadline = c.clock() + UP_TIMEOUT_S  # the wait and the settle share it
    now, back = _wait_init(c.runner, before_init, c.sleep, c.clock, deadline)
    c.steps.append(back)
    if now is None:  # rule 8: the net is kept; a person decides
        return c.done("failed", False, rollback="failed", rsteps=(back,), hold=True)
    c.steps.append(settle(c.runner, c.sleep, c.clock, deadline))
    try:
        got = c.fns.facts(c.runner, kernel=False)
    except Exception as e:  # noqa: BLE001 - the checks cannot run: never a pass
        step = Step("boot facts", False, f"could not read: {exc_text(e)}")
        c.steps.append(step)
        return c.done("failed", False, rollback="failed", rsteps=(step,), hold=True)
    v = verify_boot(c.fns, c.runner, c.cfg, c.host, got, got.running, before, c.sleep, c.clock,
                    settled=c.steps[-1].ok)  # fmt: skip
    steps = tuple(s for s in v.steps if s.name != "kernel")  # the node's kernel: no check
    c.steps.extend(steps)
    if v.ok:
        return c.done("passed", True, pickups=v.pickups)
    bad = c.steps[-len(steps) - 1 :] if steps else c.steps[-1:]  # the settle step, then verify
    first = next((f"{s.name}: {s.detail}" for s in bad if not s.ok), "verify did not run")
    cause = Step("cause", True, v.cause or first)
    no_fb = Step("way back", False, "no fallback for a container; a person decides")
    return c.done("failed", v.ran, rollback="failed", pickups=v.pickups, hold=True,
                  rsteps=(cause, no_fb))  # fmt: skip
