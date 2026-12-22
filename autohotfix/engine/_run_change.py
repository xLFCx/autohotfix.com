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
After the pip/npm rows, the OS groups (`_run_os`: the apt batch, its window row, the stale
window row) run through the same stops; once one is not passed + all_checks_ran, no later
apt/stale change starts on the host this run (halt on failure). Rows are written by `settle`.
"""

from __future__ import annotations

import itertools
import os
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime

from autohotfix.config.model import Config
from autohotfix.config.window import in_window, next_window_start
from autohotfix.engine import _bad_release, _run_progress
from autohotfix.engine._prewrite import OUTSIDE_WINDOW
from autohotfix.engine._run_cve_text import keep_vuln_text
from autohotfix.engine._run_plan import HostPlan
from autohotfix.engine.decide import Row, Waivers
from autohotfix.engine.payload import apply_payload, broken_payload, refusal
from autohotfix.engine.record import record_hold, record_result, record_start
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.registry import fresh
from autohotfix.state.bad_releases import open_bad_releases
from autohotfix.state.controls import kill_switch, paused
from autohotfix.state.holds import open_holds
from autohotfix.state.needs_human import breaker, record_breaker_trip
from autohotfix.state.pkg_holds import PULL_IN
from autohotfix.state.store import Store

# A scheduler run waives nothing (decision 0011): the same shape `lane` records.
WAIVERS = {
    "allow_new": False,
    "allow_major": False,
    "waive_age": False,
    "by": None,
    "reason": None,
}
# Change numbers are unique per process, so two runs in one second never share a tag (M3).
_SEQ = itertools.count(1)
# the OS trees' progress lanes (decision 0081 r1): _run_apt.APT, _run_stale.STALE (they import
# this module, so the names are spelled here)
_OS_LANES = {"apt": "apt", "stale": "os"}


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
    read_trees: list[tuple[str, str]] = field(default_factory=list)  # (host, tree) fully planned
    reboot_needs: dict = field(default_factory=dict)  # host id -> RebootNeed (decision 0031)


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def unstarted(r: RowPlan, status: Status, why: str) -> RowPlan:
    if r.status in ("apply_now", "apply_in_window"):
        return replace(r, status=status, why=keep_vuln_text(r, why), when=None)
    return r


def run_changes(ctx, cfg, host, store, st: RunState, runner, plan: HostPlan, placed, os_ops):
    """pip/npm rows (apply_now, then the window row), then `_run_os.OS` groups (handed in)."""
    order = {"apply_now": 0, "apply_in_window": 1}
    mine = [r for r in placed if r.status in order and r.tree not in os_ops.trees]
    todo = [[r] for r in sorted(mine, key=lambda r: order[r.status])]  # stable sort
    todo += os_ops.groups(placed)
    out = [r for r in placed if r.status not in order]
    held = ""
    stopped: tuple[Status, str] | None = None  # this host only: paused or held meanwhile
    trees: dict[str, tuple[Status, str]] = {}  # tree -> why its later rows do not start
    lanes = {t.path: t.kind for t in host.trees} | _OS_LANES  # progress (decision 0081 r1)
    os_halt: tuple[Status, str] | None = None  # an OS change did not pass: no later one
    for group in todo:
        tree = group[0].tree
        if st.stop is None:  # another writer may have tripped or set them meanwhile
            check_stops(store, cfg, ctx.now(), st, "before the next change")
        if st.stop is None and stopped is None:
            stopped = host_stop(store, cfg, host.id, ctx.now(), st)
        halt = trees.get(tree) or (os_halt if tree in os_ops.trees else None)
        if (why := st.stop or stopped or (("held", held) if held else None) or halt) is not None:
            out.extend(unstarted(r, *why) for r in group)
            continue
        _run_progress.note(ctx, host.id, lanes.get(tree, tree))
        if tree in os_ops.trees:
            rows, outcome, tag, hold = os_ops.run(ctx, cfg, host, store, st, runner, plan, group)
        else:
            row, outcome, tag, hold = _one(ctx, cfg, host, store, st, runner, plan, group[0])
            rows = [row]
        out.extend(rows)
        if tag is None:  # not started (the window closed): nothing to halt on
            continue
        bad = outcome != "passed" or not _ran(st)
        if bad and outcome != "did_not_run":
            needs = f"change {tag} on this tree needs a person (decision 0023)"
            trees[tree] = ("needs_human", needs)
        if bad and tree in os_ops.trees:  # halt on failure: no later apt/stale change this run
            os_halt = ("did_not_run", f"not started: change {tag} on this host did not pass")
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


def next_tag(st: RunState) -> str:
    st.n += 1
    return f"{st.tag_base}-{next(_SEQ)}"


def _one(ctx, cfg, host, store, st: RunState, runner, plan: HostPlan, r: RowPlan):
    tree, lane = plan.trees[r.tree]
    tag = next_tag(st)
    # decision 0029, final review I1: an apply_now row never restarts; the window row only
    # while the deploy window is still open, read again right before this change.
    may_disrupt = r.status == "apply_in_window" and in_window(host.windows, "deploy", ctx.now())
    kind = f"change_{lane.kind}"
    wrote: list[bool] = []

    def on_start() -> None:
        record_start(store, host.id, tag, tree.path, lane.kind, WAIVERS)
        wrote.append(True)

    row = Row(host.id, tree.path, ((r.name, str(r.target)),))

    def change():
        return ctx.change(
            lane, runner, cfg, host, tree, row, fresh(ctx.fetchers[lane.kind]), ctx.now(),
            Waivers(), tag, sleep=ctx.sleep, clock=ctx.clock, on_write_start=on_start,
            may_disrupt=may_disrupt, pkg_holds=ctx.pkg_holds, bad_releases=ctx.bad_releases,
        )  # fmt: skip

    outcome, p, hold_why = settle(ctx, store, st, host.id, kind, tree.path, r.name, tag, change,
                                  wrote)  # fmt: skip
    if outcome == "did_not_run":
        refused_why = p.get("refused") or "see the change row"
        why = keep_vuln_text(r, f"change {tag} did not run: {refused_why}")
        if str(refused_why).startswith(PULL_IN):  # 0081 r4: the re-preview pulls in a held one
            return replace(r, status="held_upstream", why=why, when=None), outcome, tag, None
        if not may_disrupt and str(refused_why).endswith(OUTSIDE_WINDOW):
            nxt = next_window_start(host.windows, "deploy", ctx.now())
            when = None if nxt is None else nxt.astimezone(UTC).isoformat(timespec="seconds")
            return replace(r, status="outside_window", why=why, when=when), outcome, tag, None
        return replace(r, status="did_not_run", why=why, when=None), outcome, tag, None
    why = f"{r.why}; change {tag} {outcome}{_bad_release.row_note(p)}"
    return replace(r, why=why), outcome, tag, hold_why


def settle(ctx, store, st, host_id, kind, tree, name, tag, change, wrote, hold_why=lambda: None,
           waivers=WAIVERS):  # fmt: skip
    """Run ``change()`` (a ChangeResult), then write exactly the rows `lane` writes: the hold
    row first when the rollback is not proven (0026; ``hold_why()`` names it for a change with
    no rollback), then the `kind` row. A raise after the start row holds the host (rollback
    state unknown). ``waivers``: the record of who waived what (0011). Returns (outcome,
    payload, hold why). A change whose rollback makes its new versions bad releases (decision
    0082) gets them recorded after the hold row and before the change row, listed in the row's
    `bad_releases`."""
    res = None
    try:
        res = change()
        p = apply_payload(res, tree, tag, host_id)
    except Exception as e:  # noqa: BLE001 - run_change never raises; the payload might
        if res is None and not wrote:  # nothing was written
            p = refusal(_exc(e), kind) | {"mode": "apply", "tree": tree, "tag": tag}
        else:  # 0021/0040: record its own outcome, salvage the rollback facts
            p = broken_payload(res or object(), kind, _exc(e), host_id, tag)[1]
            p.pop("_kind", None)
            p["tree"] = tree
            if res is None:  # raised after its start: rollback state unknown (0026)
                why = f"change {tag} raised after it started: {_exc(e)}; rollback state unknown"
                p["host_hold"] = True
                p["hold_reason"] = why
                p["_hold"] = {"host": host_id, "tag": tag, "reason": why}
    p["waivers"] = waivers  # a person's reboot records its own (_cli_reboot)
    hold = p.pop("_hold", None)
    if hold is not None and res is not None and (why := hold_why()):
        hold["reason"] = p["hold_reason"] = why
    outcome = p.get("outcome", "failed")
    if hold is not None and not record_hold(lambda: Store(ctx.state), host_id, hold, ctx.sleep):
        st.failed.append(f"{host_id} {tag}: hold row not recorded")
    if res is not None:  # decision 0082: a rolled-back release is held everywhere
        _hold_bad(ctx, store, st, host_id, tree, kind.removeprefix("change_"), res, tag, p)
    try:
        record_result(store, kind, host_id, p)
    except Exception as e:  # noqa: BLE001 - 0021/0040: after a possible write, failed
        if outcome != "did_not_run":
            outcome = "failed"
            st.failed.append(f"{host_id} {tag}: change row not recorded: {_exc(e)}")
    ran = p.get("all_checks_ran") is True
    st.changes.append(RunChange(host_id, tree, name, tag, outcome, ran))
    if outcome == "passed" and not ran:  # 0021: a check that could not run is never a pass
        st.failed.append(f"{host_id} {tag}: passed without every check run (needs a person)")
    return outcome, p, hold.get("reason") if hold is not None else None


def _hold_bad(ctx, store, st: RunState, host_id, tree, kind, res, tag, p: dict) -> None:
    """Decision 0082: record the change's one new version as a bad release when its rollback
    says so (`p["bad_releases"]`; a change of several packages records none and sets
    `p["bad_releases_skipped"]` to their number), then read them again into the run's own map, so no later change
    of THIS run (another tree, another host) installs one either. A record or a re-read that
    fails stops every later change of the run (0021: never "nothing is held")."""
    try:
        bad, several = _bad_release.record(store, host_id, tree, kind, res, tag)
        if several:  # several packages moved together: none is marked (op 2026-12-07)
            p["bad_releases_skipped"] = several
        if not bad:
            return
        p["bad_releases"] = bad
        if isinstance(ctx.bad_releases, dict):
            ctx.bad_releases.update(open_bad_releases(store))
        else:
            raise TypeError("the run's bad releases cannot be updated")
    except Exception as e:  # noqa: BLE001 - the change row still follows; never silent
        st.failed.append(f"{host_id} {tag}: bad release not recorded or not read: {_exc(e)}")
        if st.stop is None:
            why = f"bad release of change {tag} not recorded or not read again: {_exc(e)}"
            st.stop = ("did_not_run", f"{why} (decision 0082)")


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
