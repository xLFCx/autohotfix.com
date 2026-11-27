# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The reboot change (decisions 0028, 0031, 0049): one host, lane `reboot`, ledger kind
`change_reboot` (the caller records it through `settle`, as `change_apt` is).

Order:
1. Precheck, read-only, every failure `did_not_run` before any write: the boot facts, the
   units to verify (`_verify.units_before`), every package's rollback copy (ruling S), and,
   when a new kernel will boot (newest known and not running, or a kernel package pending),
   the previous-kernel fallback: a version-specific GRUB entry for the RUNNING kernel and
   `next_entry` support (`grub_read`). None: `needs_you` = `refused` = `NO_FALLBACK` (rule
   7, ruling O), all checks ran, and neither `on_write_start` nor the install happens.
2. `on_write_start` (the net and `change_started`, engine side), then the exact install of
   the pending reboot_work packages as `auto` copies (ruling C; apply_apt calls the hook
   right before its first write). No packages: the hook is called here. A failed install
   is rolled back and the host is not rebooted.
3. The facts again: the expected kernel is the newest AFTER the install (a pinned host
   expects the running one). When it is new, the fallback entry is read again (the install
   rewrote grub.cfg); gone, or the facts unreadable: roll the install back, no reboot.
4. `systemctl reboot` (rc 0, unreachable, timeout: sent; another rc: not sent, the install
   is rolled back). Wait for a new boot id (`_wait`); none in 900 s: failed, all_checks_ran
   false, host hold, the net kept, the reason names the revert command (rule 8).
5. Settle (`systemctl is-system-running --wait`: running or degraded, inside the same 900 s),
   then verify (`_verify`). Passed only when every check ran and passed.
6. Ruling N: the fallback runs ONLY on a determinate failure (a check that ran found a wrong
   kernel, a unit down, reboot-required, a stale core unit) AND a NEW kernel booted:
   `grub-reboot <entry>`, reboot, wait, settle, verify that kernel and the units (rule 6).
   Failed either way; rollback ok only when proven (and the person is told the new kernel
   is still the default), else a host hold (0026). A check that could not run with nothing
   failed, or a failure without a new kernel booted: no second reboot, held.

The caller checks the reboot window (and `--outside-window`). `on_write_start` returns the
net it took (`take_and_record`'s `NetTaken`, ruling O); its ref names the revert command.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import replace
from fnmatch import fnmatchcase

from autohotfix.apt.apply import WriteRefused
from autohotfix.config.model import Config, Host
from autohotfix.engine._run_reboot_plan import RebootNeed
from autohotfix.engine.change import ChangeResult
from autohotfix.lanes.result import Step
from autohotfix.reboot._state import LANE, RebootChange, exc_text
from autohotfix.reboot._verify import units_before, verify_boot
from autohotfix.reboot._wait import (
    POLL_S,
    REBOOT_ARGV,
    UP_TIMEOUT_S,
    grub_reboot,
    send_reboot,
    settle,
    wait_boot,
)
from autohotfix.reboot.copies import UNRECORDED
from autohotfix.reboot.fns import RebootFns
from autohotfix.reboot.grub import fallback_entry
from autohotfix.target.runner import Runner

__all__ = ["KIND", "LANE", "NO_FALLBACK", "POLL_S", "REBOOT_ARGV", "UP_TIMEOUT_S", "reboot_host"]

KIND = "change_reboot"
NO_FALLBACK = "no previous-kernel fallback (GRUB next_entry not available); reboot by hand"
# Packages whose install can make a new kernel boot (a subset of 0035's reboot work).
KERNEL_PATTERNS = ("linux-image-*", "linux-signed-*", "linux-generic*", "linux-virtual*",
                   "pve-kernel-*", "proxmox-kernel-*")  # fmt: skip
_ID = r"[A-Za-z0-9_.+~:][A-Za-z0-9_.+~:-]*"
_ENTRY_RE = re.compile(rf"{_ID}(?:>{_ID})*")  # no leading "-": grub-reboot takes no "--"
_NET_STEP = "safety net"  # apply_apt's step when on_write_start raised WriteRefused


def _fallback(c: RebootChange, running: str) -> tuple[str | None, str]:
    """(the grub-reboot entry for the running kernel, "") or (None, why). Raises when the
    GRUB read could not run."""
    g = c.fns.read_grub(c.runner)
    if g.cfg is None or not g.next_entry:
        return None, g.why or "GRUB next_entry is not supported"
    entry = fallback_entry(g.cfg, running)
    if entry is None:
        return None, f"no entry in grub.cfg boots the running kernel {running}"
    if not _ENTRY_RE.fullmatch(entry):
        return None, f"unusable GRUB entry id {entry!r}"
    return entry, ""


def _is_kernel(name: str) -> bool:
    return any(fnmatchcase(name, p) for p in KERNEL_PATTERNS)


def _kernel_pending(need: RebootNeed) -> bool:
    return any(_is_kernel(a.up.name) for a in need.packages)


def reboot_host(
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
    if need.kind != "reboot" or need.host != host.id:
        raise ValueError(f"not a reboot need of {host.id}: {need.kind} for {need.host}")
    c = RebootChange(runner, cfg, host, need, tag, on_write_start, fns or RebootFns(), sleep, clock)
    try:
        pre = c.fns.facts(runner, kernel=True)
        c.steps.append(Step("boot facts", True, f"running {pre.running}, newest {pre.newest}"))
        before = units_before(c.fns, runner, host, need)
        c.steps.append(Step("units before", True, f"{len(before)} unit(s) probed"))
        if bad := c.fns.copies(runner, need.packages):
            c.steps.append(Step("rollback copies", False, bad))
            return c.done(
                "did_not_run",
                True,
                refused=bad,
                needs_you=bad if bad.startswith(UNRECORDED) else None,
            )
        entry = None
        if (pre.newest is not None and pre.newest != pre.running) or _kernel_pending(need):
            entry, why = _fallback(c, pre.running)
            c.steps.append(Step("previous-kernel fallback", entry is not None, entry or why))
            if entry is None:
                return c.done("did_not_run", True, refused=NO_FALLBACK, needs_you=NO_FALLBACK)
    except Exception as e:  # noqa: BLE001 - BootProbeFailed or worse: nothing was sent
        c.steps.append(Step("precheck", False, exc_text(e)))
        return c.done("did_not_run", False, refused=f"precheck: {exc_text(e)}")
    if (stop := _write(c)) is not None:
        return stop
    return _reboot(c, pre, before, entry)


def _write(c: RebootChange) -> ChangeResult | None:
    """on_write_start and the install; a ChangeResult when the change ends here."""

    def hook() -> None:
        c.net = c.on_write_start()

    rows = [replace(a, status="auto") for a in c.need.packages]  # ruling C
    if not rows:
        try:
            hook()
        except WriteRefused as e:
            c.steps.append(Step(_NET_STEP, False, e.why))
            return c.done("did_not_run", True, refused=e.why, before_write=True)
        except Exception as e:  # noqa: BLE001 - no trace of the start: do not write
            why = f"could not record the change start: {exc_text(e)}"
            return c.done("did_not_run", False, refused=why)
        return None
    try:
        res = c.fns.apply(c.runner, rows, c.tag, hook)
    except Exception as e:  # noqa: BLE001 - apply_apt never raises after its first write
        c.steps.append(Step("apt-get install", False, exc_text(e)))
        return c.done(
            "did_not_run", False, refused=f"unexpected error before any write: {exc_text(e)}"
        )
    c.apt = res
    if res.outcome == "did_not_run":
        bad = next((s for s in res.steps if not s.ok), Step("apply", False, "no reason given"))
        net = bad.name == _NET_STEP and not (res.install_sent or res.write_sent)  # 0047
        return c.done("did_not_run", res.all_checks_ran, refused=f"{bad.name}: {bad.detail}",
                      before_write=net)  # fmt: skip
    if res.outcome == "failed":
        if not (res.install_sent or res.write_sent):
            return c.done("failed", res.all_checks_ran)
        cause = next((f"{s.name}: {s.detail}" for s in res.steps if not s.ok), "apply failed")
        return c.undo(cause, res.all_checks_ran)
    return None


def _reboot(c: RebootChange, pre, before, entry) -> ChangeResult:
    expected = pre.newest or pre.running
    if c.apt is not None:  # the install moved the newest kernel (or not: pinned)
        try:
            post = c.fns.facts(c.runner, kernel=True)
            expected = post.newest or post.running
            c.steps.append(Step("expected kernel", True, expected))
            if expected != pre.running:
                entry, why = _fallback(c, pre.running)
                if entry is None:
                    return c.undo(f"after the install: {NO_FALLBACK}: {why}", True)
        except Exception as e:  # noqa: BLE001 - cannot know what will boot: do not reboot
            return c.undo(f"after the install: {exc_text(e)}", False)
    sent = send_reboot(c.runner)
    c.steps.append(sent)
    if not sent.ok:
        return c.undo(sent.detail, True)
    c.sent = True
    deadline = c.clock() + UP_TIMEOUT_S  # the wait and the settle share it (ruling N)
    got, back = wait_boot(c.runner, c.fns.facts, pre.boot_id, c.sleep, c.clock, deadline)
    c.steps.append(back)
    if got is None:  # rule 8: the net is kept; a person decides
        return c.done("failed", False, rollback="failed", rsteps=(back,), hold=True)
    c.steps.append(settle(c.runner, c.sleep, c.clock, deadline))
    v = verify_boot(c.fns, c.runner, c.cfg, c.host, got, expected, before, c.sleep, c.clock,
                    settled=c.steps[-1].ok)  # fmt: skip
    c.steps.extend(v.steps)
    if v.ok:
        return c.done("passed", True, pickups=v.pickups)
    bad = c.steps[-len(v.steps) - 1 :]  # the settle step, then the verify steps
    first = next((f"{s.name}: {s.detail}" for s in bad if not s.ok), "verify did not run")
    cause = Step("cause", True, v.cause or first)  # a determinate failure is named first
    if not v.determinate:  # ruling N: "could not check" never reboots the host again
        why = (
            "no determinate failure (a check could not run, or a unit is active but not "
            "serving): no fallback; verify the host by hand"
        )
    elif got.running == pre.running or entry is None:
        why = f"no new kernel booted (running {got.running}): no fallback applies"
    else:
        return _fallback_boot(c, pre, before, entry, got, v, cause, expected)
    return c.done("failed", v.ran, rollback="failed", pickups=v.pickups, hold=True,
                  rsteps=(cause, Step("way back", False, why)))  # fmt: skip


def _fallback_boot(c: RebootChange, pre, before, entry, got, v, cause, new) -> ChangeResult:
    """Rule 6: boot the previous kernel once, wait, settle, verify that kernel and the units."""
    rsteps = [cause]

    def held(ran: bool, pickups=v.pickups) -> ChangeResult:
        return c.done("failed", ran, rollback="failed", rsteps=rsteps, hold=True,
                      pickups=pickups)  # fmt: skip

    rsteps.append(grub_reboot(c.runner, entry))
    if not rsteps[-1].ok:  # next_entry not set: never reboot into the new kernel again
        return held(False)
    rsteps.append(send_reboot(c.runner, "fallback reboot"))
    if not rsteps[-1].ok:
        return held(False)
    deadline = c.clock() + UP_TIMEOUT_S
    got2, back = wait_boot(c.runner, c.fns.facts, got.boot_id, c.sleep, c.clock, deadline)
    rsteps.append(replace(back, name=f"fallback {back.name}"))
    if got2 is None:
        return held(False)
    settled = settle(c.runner, c.sleep, c.clock, deadline)
    rsteps.append(replace(settled, name=f"fallback {settled.name}"))
    v2 = verify_boot(c.fns, c.runner, c.cfg, c.host, got2, pre.running, before, c.sleep,
                     c.clock, full=False, settled=settled.ok)  # fmt: skip
    rsteps += [replace(s, name=f"fallback {s.name}") for s in v2.steps]
    pickups = (*v.pickups, *v2.pickups)
    if not v2.ok:
        return held(v.ran and v2.ran, pickups)
    pkgs = [a.up.qualified for a in c.need.packages if _is_kernel(a.up.name)]
    what = ", ".join(pkgs) or f"the package of kernel {new}"
    rsteps.append(Step("next reboot", True, f"kernel {new} stays installed and is still the "
                       f"default: remove or hold {what} before the next reboot"))  # fmt: skip
    return c.done("failed", v.ran and v2.ran, rollback="ok", rsteps=rsteps, pickups=pickups)
