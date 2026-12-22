# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One host's reboot turn (decisions 0029, 0031, 0048, 0049), shared by the reboot phase
(`_run_reboot`) and `autohotfix reboot` (`_cli_reboot`). In order, every refusal before a
write being a row and nothing sent:

1. the key check and the host lock, taken again (decision 0032); a busy lock is lock_busy;
2. the kill switch and the breaker (`check_stops`, 0025/0034), the pause and the hold
   (`host_stop`, 0026/0033); ruling V: another member of the target's reboot group
   (`reboot_group`, else the host id) with an open hold, which includes a change in flight
   (a `change_started` no result follows, `state/holds.py`), is `queued` "group G busy: H",
   so the phase and `autohotfix reboot` never reboot two members at once; an open
   needs-human on tree `reboot` (0023);
3. the reboot window read NOW (0029): closed is outside_window with the next start, unless a
   person passed `--outside-window` (recorded with `--by` / `--reason`);
4. the self-guard (ruling P), before anything else touches the target: the target's machine
   id equal to the appliance's is needs_you "this host runs the appliance: reboot it by
   hand"; a read that fails is did_not_run;
5. the need (`need_of(runner)`: the phase re-checks its planned need, ruling R; the CLI
   plans it);
6. the net plan (`_run_reboot_net`, 0048) and, for a container, the backend;
7. the change by `need.kind`: `reboot_host` (lane `reboot`, kind `change_reboot`) or
   `restart_container` (lane `restart_ct`, kind `change_restart_ct`), tree `reboot`, written
   by `settle`. Its `on_write_start` takes the net, reads the stops and the window again
   (`_run_recheck`: a net can take an hour), then records `change_started`, as the risky apt
   change does; a failed take is WriteRefused: did_not_run, refused_before_write
   (0047: the breaker does not count it). `ChangeResult.needs_you` (rule 7, ruling O) is a
   needs_you row, read from the field.

8. after a PASSED change that installed packages (install mode only, ruling R7): the host's
   amended `apt_outcome` (`_apt_outcome.after_reboot`, decision 0080 r5), so what the same
   run installed never alerts.

`Turn.verdict`: held (the change left a host hold, whatever its outcome), passed (every
check ran), failed, or not_started (nothing was sent).
"""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Literal

from autohotfix.apt.apply import WriteRefused
from autohotfix.config.model import Config, Host
from autohotfix.config.window import in_window, next_window_start
from autohotfix.engine import _apt_outcome as apt_outcome
from autohotfix.engine._run_change import (
    WAIVERS,
    RunState,
    check_stops,
    host_stop,
    next_tag,
    settle,
)
from autohotfix.engine._run_host import key_problem
from autohotfix.engine._run_net import take_and_record
from autohotfix.engine._run_recheck import recheck
from autohotfix.engine._run_reboot_net import TurnNet, ct_backend, plan_turn_net
from autohotfix.engine._run_reboot_plan import REBOOT, RebootNeed
from autohotfix.engine.record import record_start
from autohotfix.engine.schedule import QUEUE_RETRY, RowPlan, Status
from autohotfix.reboot.selfguard import self_guard
from autohotfix.state.holds import IN_FLIGHT, open_holds
from autohotfix.state.lock import LockTimeout, host_lock
from autohotfix.state.needs_human import open_needs_human
from autohotfix.state.store import Store
from autohotfix.target.keys import key_for
from autohotfix.target.runner import TargetUnreachable

KINDS = {"reboot": "change_reboot", "restart_ct": "change_restart_ct"}
CLOSED = "the reboot window closed before this reboot (decision 0029)"
OUTSIDE = (
    "outside the reboot window: run it inside the window, or pass --outside-window "
    "(recorded with --by and --reason) (decision 0049 rule 10)"
)
Verdict = Literal["passed", "failed", "held", "not_started"]


@dataclass(frozen=True)
class Turn:
    row: RowPlan
    verdict: Verdict
    tag: str | None = None


def reboot_row(host_id: str, status: Status, why: str, when: str | None = None) -> RowPlan:
    return RowPlan(host_id, REBOOT, REBOOT, None, None, status, why, when)


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _not(host_id: str, status: Status, why: str, when: str | None = None) -> Turn:
    return Turn(reboot_row(host_id, status, why, when), "not_started")


def host_turn(ctx, cfg: Config, host: Host, store: Store, st: RunState, need_of,
              person: dict | None = None) -> Turn:  # fmt: skip
    """`need_of(runner)` gives the RebootNeed, or a RowPlan when there is none to run.
    `person` is {by, reason, outside_window} of `autohotfix reboot`, None in the phase.
    Never raises."""
    if st.stop is not None:
        return _not(host.id, *st.stop)
    try:
        key = key_for(host, ctx.key, ctx.keys_dir)
    except TargetUnreachable as e:  # no key: nothing is sent (decision 0021)
        return _not(host.id, "did_not_run", e.stderr)
    if bad := key_problem(key):
        return _not(host.id, "did_not_run", f"key file {key}: {bad} (decision 0044)")
    with ExitStack() as stack:
        try:
            stack.enter_context(
                host_lock(ctx.state, host.id, ctx.lock_timeout_s, ctx.sleep, ctx.clock)
            )
        except LockTimeout:
            why = f"host lock busy: another writer is running on {host.id} (decision 0032)"
            return _not(host.id, "lock_busy", why)
        except (OSError, ValueError) as e:
            return _not(host.id, "did_not_run", f"host lock: {_exc(e)}")
        started = len(st.changes)
        try:
            return _locked(ctx, cfg, host, store, st, key, need_of, person)
        except Exception as e:  # noqa: BLE001 - never a traceback; after a change: failed
            why = f"unexpected error: {_exc(e)}"
            if len(st.changes) > started:
                st.failed.append(f"{host.id}: {why}")
                return Turn(reboot_row(host.id, "refused", f"{why} after a change ran"), "failed")
            return _not(host.id, "did_not_run", why)


def _group_busy(
    store: Store, cfg: Config, host: Host, *, ignore_tag: str | None = None
) -> str | None:
    """Ruling V: why another member of the host's group blocks it ("group G busy: H (...)"),
    None when none does. A member's open hold counts, a change in flight included; a hold
    whose tag is `ignore_tag` is skipped. This turn's own start is already skipped by the
    own-host test (`h.id != host.id`); `ignore_tag` is defence in depth. Raises when the
    holds cannot be read."""
    group = host.reboot_group or host.id
    holds = open_holds(store)
    for h in sorted(cfg.hosts, key=lambda h: h.id):
        hold = holds.get(h.id)
        if h.id == host.id or (h.reboot_group or h.id) != group or hold is None:
            continue
        if ignore_tag is not None and hold.tag == ignore_tag:
            continue
        if IN_FLIGHT in hold.reason:  # an in-flight start row, no result yet
            what = f"change {hold.tag} in flight (or stopped)"
        else:
            what = hold.reason
        return f"group {group} busy: {h.id} (held since {hold.since}: {what}) (decision 0031)"
    return None


def _locked(ctx, cfg, host: Host, store: Store, st: RunState, key: Path, need_of, person):
    now = ctx.now()
    check_stops(store, cfg, now, st, f"at the reboot of {host.id}")
    if st.stop is not None:
        return _not(host.id, *st.stop)
    if (stop := host_stop(store, cfg, host.id, now, st)) is not None or st.stop is not None:
        return _not(host.id, *(stop or st.stop))
    try:
        if (busy := _group_busy(store, cfg, host)) is not None:
            retry = (now + QUEUE_RETRY).astimezone(UTC).isoformat(timespec="seconds")
            return _not(host.id, "queued", busy, retry)
        nh = [n for n in open_needs_human(store) if n.host == host.id and n.tree == REBOOT]
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is open: no more writes
        st.stop = ("did_not_run", f"cannot read the holds or the needs-human list: {_exc(e)}")
        return _not(host.id, *st.stop)
    if nh:
        why = (
            f"open needs-human result {nh[-1].tag} since {nh[-1].at}: ack it first (decision 0023)"
        )
        return _not(host.id, "needs_human", why)
    if not (person and person.get("outside_window")) and not in_window(host.windows, "reboot",
                                                                       now):  # fmt: skip
        nxt = next_window_start(host.windows, "reboot", now)
        when = None if nxt is None else nxt.astimezone(UTC).isoformat(timespec="seconds")
        return _not(host.id, "outside_window", OUTSIDE if person else CLOSED, when)
    try:
        runner = ctx.make_runner(host, key, ctx.known_hosts)
    except Exception as e:  # noqa: BLE001
        return _not(host.id, "did_not_run", f"cannot make the runner: {_exc(e)}")
    if (guard := self_guard(runner, ctx.reboot.machine_id)) is not None:  # ruling P: first
        return _not(host.id, *guard)  # before need_of: the CLI's apt plan writes the index
    need = need_of(runner)
    if isinstance(need, RowPlan):
        return Turn(need, "not_started")
    return _change(ctx, cfg, host, store, st, runner, need, person)


def _advisory_group_check(store: Store, cfg: Config, host: Host) -> None:
    """Before the net is taken: refuse early when a peer is already busy, so no snapshot or
    backup is wasted. Advisory only: a clear read here proves nothing (a peer may start next),
    and a failed read is ignored; `_claim_then_check` after the start row is the authority."""
    try:
        busy = _group_busy(store, cfg, host)
    except Exception:  # noqa: BLE001 - advisory: the claim-then-check reads again, closed
        return
    if busy is not None:
        raise WriteRefused(busy)


def _claim_then_check(store: Store, cfg: Config, host: Host, tag: str) -> None:
    """Decision 0031 "claim, then check": this turn's `change_started` is written, so a peer
    that checks now sees it. Re-read the group; another member open (own tag ignored) is a
    WriteRefused: nothing is sent, did_not_run. Fails closed when the holds cannot be read."""
    try:
        busy = _group_busy(store, cfg, host, ignore_tag=tag)
    except Exception as e:  # noqa: BLE001 - cannot prove the group is free: send nothing
        raise WriteRefused(f"cannot read the group's holds: {_exc(e)} (decision 0031)") from None
    if busy is not None:
        raise WriteRefused(busy)


def _change(ctx, cfg, host: Host, store, st: RunState, runner, need: RebootNeed, person) -> Turn:
    if need.kind not in KINDS or need.host != host.id:
        return _not(host.id, "refused", f"not a reboot or container restart: {need.why}")
    hp = TurnNet()
    if (bad := plan_turn_net(ctx, cfg, host, runner, hp, store)) is not None:
        return _not(host.id, *bad)
    backend = None
    if need.kind == "restart_ct":
        got = ct_backend(ctx, cfg, host, runner, hp)
        if isinstance(got, tuple):
            return _not(host.id, *got)
        backend = got
    tag = next_tag(st)
    rec = WAIVERS if person is None else WAIVERS | person  # 0011: who asked, and why
    wrote: list[bool] = []
    results: list = []

    def on_start():
        _advisory_group_check(store, cfg, host)  # saves a wasted net; never a pass
        taken = take_and_record(ctx, store, host, hp, tag)  # raises WriteRefused: nothing sent
        outside = person is not None and person.get("outside_window")
        recheck(ctx, store, cfg, host, st, None if outside else "reboot")
        record_start(store, host.id, tag, REBOOT, need.kind, rec)
        wrote.append(True)
        _claim_then_check(store, cfg, host, tag)  # decision 0031: claim, then check
        return taken

    def change():
        if need.kind == "reboot":
            res = ctx.reboot.change(runner, cfg, host, need, tag, on_start, ctx.reboot,
                                    ctx.sleep, ctx.clock)  # fmt: skip
        else:
            res = ctx.reboot.restart_ct(backend, runner, cfg, host, need, tag, on_start,
                                        ctx.reboot, ctx.sleep, ctx.clock)  # fmt: skip
        results.append(res)
        return res

    outcome, p, hold = settle(ctx, store, st, host.id, KINDS[need.kind], REBOOT, REBOOT, tag,
                              change, wrote, waivers=rec)  # fmt: skip
    if outcome == "did_not_run":
        res = results[0] if results else None
        if res is not None and getattr(res, "needs_you", None):  # rule 7: a person acts
            return Turn(reboot_row(host.id, "needs_you", f"change {tag} did not run: "
                                   f"{res.needs_you}"), "not_started", tag)  # fmt: skip
        why = f"change {tag} did not run: {p.get('refused') or 'see the change row'}"
        return Turn(reboot_row(host.id, "did_not_run", why), "not_started", tag)
    what = "container restart" if need.kind == "restart_ct" else "reboot"
    why = f"{what} needed: {need.why}; change {tag} {outcome}"
    if hold:
        why += f"; host held: {hold}"
    ok = outcome == "passed" and p.get("all_checks_ran") is True
    verdict: Verdict = "held" if hold else "passed" if ok else "failed"  # a hold stops a group
    if verdict == "passed" and need.packages:  # I1: what it installed is no longer pending
        _outcome_after(store, st, host.id, need, tag)
    return Turn(reboot_row(host.id, "apply_in_window", why), verdict, tag)


def _outcome_after(store: Store, st: RunState, host_id: str, need: RebootNeed, tag: str) -> None:
    """Decision 0080 r5 (I1): a passed reboot change installed `need.packages`; append the
    host's amended `apt_outcome` so `apt_security` does not page for them. A failed, held or
    rolled-back change writes nothing (the packages stay pending). A write error is `failed`,
    like the host pass's own outcome write; the alert then keeps its state until the next
    plan."""
    try:
        apt_outcome.after_reboot(store, host_id, [(a.up.qualified, a.up.new) for a in
                                                  need.packages], tag)  # fmt: skip
    except Exception as e:  # noqa: BLE001
        st.failed.append(f"{host_id}: apt outcome not recorded after {tag}: {_exc(e)}")
