# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The changes of one host in `run` (`_run_host`), after `place`.

The `apply_now` rows, then the one `apply_in_window` row, each through the lane's change
(`run_change`) with exactly the ledger rows `lane` writes: `change_started` immediately
before the first write, the hold row first when the rollback is not proven (decision 0026),
then `change_<lane>` (engine/payload.py). After each change the breaker is read again
(decision 0025) and the kill switch (0034) are read again before and after each change:
tripped/set, or unreadable, stops every later change of the run. A change that
leaves the host held stops the host's later changes; one that needs a person stops its
tree's (decision 0023). A failure to record after a possible write is failed (0021, 0040).

Before each change the host's pause (0033) and open hold (0026) are read again: paused or
held stops that host's later rows; unreadable stops the run (final review I2). Each change
gets `may_disrupt` (decision 0029, final review I1): False for an `apply_now` row, and for
the `apply_in_window` row the deploy window read again right before it; a change refused
for a restart outside the window becomes `outside_window` with the next window start.
Tags are `run-<UTC stamp>-<pid>-<n>`, n unique in the process (final review M3).
"""

from __future__ import annotations

import itertools
import os
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime

from autohotfix.config.model import Config
from autohotfix.config.window import in_window, next_window_start
from autohotfix.engine._prewrite import OUTSIDE_WINDOW
from autohotfix.engine._run_plan import HostPlan
from autohotfix.engine.decide import Row, Waivers
from autohotfix.engine.payload import apply_payload, broken_payload, refusal
from autohotfix.engine.record import record_hold, record_result, record_start
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.state.controls import kill_switch, paused
from autohotfix.state.holds import open_holds
from autohotfix.state.needs_human import breaker, record_breaker_trip
from autohotfix.state.store import Store

# A scheduler run waives nothing (decision 0011): the same shape `lane` records.
WAIVERS = {"allow_new": False, "allow_major": False, "by": None, "reason": None}
# Change numbers are unique per process, so two runs in one second never share a tag (M3).
_SEQ = itertools.count(1)


def tag_base(now: datetime) -> str:
    """`run-<UTC stamp>-<pid>`; `_one` appends `-<n>` (within the lanes' TAG_RE)."""
    return f"run-{now.astimezone(UTC):%Y%m%d%H%M%S}-{os.getpid()}"


@dataclass(frozen=True)
class RunChange:
    host: str
    tree: str
    name: str
    tag: str
    outcome: str
    all_checks_ran: bool


@dataclass
class RunState:
    tag_base: str
    n: int = 0
    stop: tuple[Status, str] | None = None  # no further change starts in this run
    breaker: dict | None = None
    kill_switch: dict | None = None  # set while the run was going
    failed: list[str] = field(default_factory=list)
    changes: list[RunChange] = field(default_factory=list)


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def unstarted(r: RowPlan, status: Status, why: str) -> RowPlan:
    if r.status in ("apply_now", "apply_in_window"):
        return replace(r, status=status, why=why, when=None)
    return r


def run_changes(ctx, cfg, host, store, st: RunState, runner, plan: HostPlan, placed):
    order = {"apply_now": 0, "apply_in_window": 1}
    todo = sorted(
        (r for r in placed if r.status in order), key=lambda r: order[r.status]
    )  # stable: apply_now rows keep their order
    out = [r for r in placed if r.status not in order]
    held = ""
    stopped: tuple[Status, str] | None = None  # this host only: paused or held meanwhile
    trees: dict[str, str] = {}
    for r in todo:
        if st.stop is None:  # another writer may have tripped or set them meanwhile
            check_stops(store, cfg, ctx.now(), st, "before the next change")
        if st.stop is None and stopped is None:
            stopped = host_stop(store, cfg, host.id, ctx.now(), st)
        if st.stop is not None:
            out.append(unstarted(r, *st.stop))
        elif stopped is not None:
            out.append(unstarted(r, *stopped))
        elif held:
            out.append(unstarted(r, "held", held))
        elif r.tree in trees:
            out.append(unstarted(r, "needs_human", trees[r.tree]))
        else:
            row, outcome, tag, hold = _one(ctx, cfg, host, store, st, runner, plan, r)
            out.append(row)
            if outcome != "did_not_run" and (outcome != "passed" or not _ran(st)):
                trees[r.tree] = f"change {tag} on this tree needs a person (decision 0023)"
            if hold:
                held = f"change {tag} left the host held: {hold} (decision 0026)"
            check_stops(store, cfg, ctx.now(), st, f"after change {tag}")
    return out


def host_stop(store: Store, cfg: Config, host_id: str, now: datetime, st: RunState):
    """The host's pause (0033) and open hold (0026), read again before each change (final
    review I2). Unreadable: did_not_run for the whole run (st.stop), never "not set"."""
    try:
        pause = paused(cfg, store, host_id, now)
        hold = open_holds(store).get(host_id)
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is set: stop writing
        st.stop = ("did_not_run", f"cannot read the pause or hold before a change: {_exc(e)}")
        return None
    if pause:
        return ("paused", f"{pause} (decision 0033)")
    if hold is not None:
        return ("held", f"host held since {hold.since}: {hold.reason} (decision 0026)")
    return None


def _ran(st: RunState) -> bool:
    return st.changes[-1].all_checks_ran


def _one(ctx, cfg, host, store, st: RunState, runner, plan: HostPlan, r: RowPlan):
    tree, lane = plan.trees[r.tree]
    st.n += 1
    tag = f"{st.tag_base}-{next(_SEQ)}"
    # decision 0029, final review I1: an apply_now row never restarts; the window row only
    # while the deploy window is still open, read again right before this change.
    may_disrupt = r.status == "apply_in_window" and in_window(host.windows, "deploy", ctx.now())
    kind = f"change_{lane.kind}"
    wrote: list[bool] = []

    def on_start() -> None:
        record_start(store, host.id, tag, tree.path, lane.kind, WAIVERS)
        wrote.append(True)

    row = Row(host.id, tree.path, ((r.name, str(r.target)),))
    res = None
    try:
        res = ctx.change(
            lane, runner, cfg, host, tree, row, ctx.fetchers[lane.kind], ctx.now(), Waivers(),
            tag, sleep=ctx.sleep, clock=ctx.clock, on_write_start=on_start,
            may_disrupt=may_disrupt,
        )  # fmt: skip
        p = apply_payload(res, tree.path, tag, host.id)
    except Exception as e:  # noqa: BLE001 - run_change never raises; the payload might
        if res is None and not wrote:  # nothing was written
            p = refusal(_exc(e), kind) | {"mode": "apply", "tree": tree.path, "tag": tag}
        else:  # 0021/0040: record its own outcome, salvage the rollback facts
            p = broken_payload(res or object(), kind, _exc(e), host.id, tag)[1]
            p.pop("_kind", None)
            p["tree"] = tree.path
            if res is None:  # raised after its start: rollback state unknown (0026)
                why = f"change {tag} raised after it started: {_exc(e)}; rollback state unknown"
                p["host_hold"] = True
                p["hold_reason"] = why
                p["_hold"] = {"host": host.id, "tag": tag, "reason": why}
    p["waivers"] = WAIVERS
    hold = p.pop("_hold", None)
    outcome = p.get("outcome", "failed")
    if hold is not None and not record_hold(lambda: Store(ctx.state), host.id, hold, ctx.sleep):
        st.failed.append(f"{host.id} {tag}: hold row not recorded")
    try:
        record_result(store, kind, host.id, p)
    except Exception as e:  # noqa: BLE001 - 0021/0040: after a possible write, failed
        if outcome != "did_not_run":
            outcome = "failed"
            st.failed.append(f"{host.id} {tag}: change row not recorded: {_exc(e)}")
    ran = p.get("all_checks_ran") is True
    st.changes.append(RunChange(host.id, tree.path, r.name, tag, outcome, ran))
    if outcome == "did_not_run":
        refused_why = p.get("refused") or "see the change row"
        why = f"change {tag} did not run: {refused_why}"
        if not may_disrupt and str(refused_why).endswith(OUTSIDE_WINDOW):
            nxt = next_window_start(host.windows, "deploy", ctx.now())
            when = None if nxt is None else nxt.astimezone(UTC).isoformat(timespec="seconds")
            return replace(r, status="outside_window", why=why, when=when), outcome, tag, None
        return replace(r, status="did_not_run", why=why, when=None), outcome, tag, None
    if outcome == "passed" and not ran:  # 0021: a check that could not run is never a pass
        st.failed.append(f"{host.id} {tag}: passed without every check run (needs a person)")
    hold_why = hold.get("reason") if hold is not None else None
    return replace(r, why=f"{r.why}; change {tag} {outcome}"), outcome, tag, hold_why


def check_stops(store: Store, cfg: Config, now: datetime, st: RunState, when: str) -> None:
    """Read the kill switch (0034) and the breaker (0025) again, failing closed: set or
    tripped sets `st.stop` with that status, unreadable sets it to did_not_run. Either way
    no further change starts in this run."""
    try:
        kill = kill_switch(store)
        flag = breaker(store, cfg, now)
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is set: stop writing
        st.stop = ("did_not_run", f"cannot read the kill switch or breaker {when}: {_exc(e)}")
        return
    if kill is not None:
        st.kill_switch = {"since": kill.since, "by": kill.by, "reason": kill.reason}
        why = f"kill switch set since {kill.since} by {kill.by}: {kill.reason} (decision 0034)"
        st.stop = ("kill_switch", why)
        return
    if flag is None:
        return
    st.breaker = asdict(flag)
    st.stop = ("breaker", f"breaker tripped {when}: {flag.reason} (decision 0025)")
    try:
        record_breaker_trip(store, cfg, now)
    except Exception as e:  # noqa: BLE001 - still stopped; the window keeps it tripped
        st.failed.append(f"breaker trip not recorded: {_exc(e)}")
