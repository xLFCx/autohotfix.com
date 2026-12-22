# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix run`: one guarded scheduler pass over every approved or watched host.

Order (each step's refusal is did_not_run with its reason; decision 0039 for every row):
1. `check_state` and `load_live` (decision 0042). Either failing: did_not_run, no host
   contacted. A state DB that is not ours gets no row at all.
2. The controls: kill switch (0034), breaker (0025), pauses, holds, open needs-human. A read
   failure: did_not_run, no host contacted. Kill switch set or breaker tripped: did_not_run,
   one row per selected host (a tripped breaker is recorded as `breaker_tripped` first).
2b. Package holds (decision 0081 r4): expired ones get their one `pkg_hold_expired` row, the
   open ones are read ONCE into `ctx.pkg_holds` (one set mid-run holds from the next run).
   A read or write failure: did_not_run "cannot read package holds", no host contacted.
3. Each selected host, sorted by id, one at a time (`_run_host`): key check, the host lock
   (0032), and inside it pause / hold / needs-human, the plan (pip/npm, then apt and the
   stale-library scan: `_run_os`), `mark_seen`, ONE `place` per host (0029, 0030) and the changes.
   `needs_you`, `reboot_work` and `watch` rows are not did_not_run. A host under watch (not
   approved, `low_risk_during_watch` on) is planned too, then narrowed (`_run_watch`, 0058).
3b. The reboot phase (`_run_reboot`, decisions 0031, 0049): ONE reboot group, its hosts one
   after another, each verified before the next; its rows replace the planned reboot rows.
4. One `run_summary` row (host_id None): {outcome, reason, kill_switch, breaker, rows,
   changes}. The same write deletes every summary but the newest RUN_SUMMARY_KEEP (launch
   review B6; decision 0068 rule 4 amendment).

Outcome: `failed` when any change failed, did not prove every check, or its row could not be
recorded (or a preview changed a target); else `did_not_run` when the run, a host, a tree or
a row did not run (did_not_run, lock_busy, breaker, kill_switch); else `passed`. Never
raises: an unexpected error is did_not_run before any change and failed after one.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from pathlib import Path

from autohotfix.config import ConfigError, load_live
from autohotfix.config.model import Host
from autohotfix.cve.osv import Osv
from autohotfix.engine import _run_progress
from autohotfix.engine._run_apt import AptFns
from autohotfix.engine._run_change import RunChange, RunState, tag_base
from autohotfix.engine._run_host import host_row, run_host
from autohotfix.engine._run_net import NetFns
from autohotfix.engine._run_prune import PruneFns
from autohotfix.engine._run_reboot import merge_rows, reboot_phase
from autohotfix.engine._run_stale import StaleFns
from autohotfix.engine._run_watch import selected
from autohotfix.engine.change import ChangeResult
from autohotfix.engine.schedule import RowPlan
from autohotfix.lanes.npm import NPM_LANE
from autohotfix.lanes.pip import PIP_LANE
from autohotfix.lanes.protocol import Lane
from autohotfix.lanes.result import Outcome
from autohotfix.reboot.fns import RebootFns
from autohotfix.registry import Fetcher, MemoFetcher, npm_releases, pypi_releases
from autohotfix.state.bad_releases import BadRelease, open_bad_releases
from autohotfix.state.bad_releases import Key as BadKey
from autohotfix.state.check import check_state
from autohotfix.state.controls import kill_switch, pauses
from autohotfix.state.holds import open_holds
from autohotfix.state.needs_human import breaker, open_needs_human, record_breaker_trip
from autohotfix.state.pkg_holds import Key, PkgHold, expire, open_pkg_holds
from autohotfix.state.store import RUN_SUMMARY, Store
from autohotfix.target.runner import Runner

SUMMARY = RUN_SUMMARY
RUN_SUMMARY_KEEP = 672  # 7 days of runs every 15 minutes: the summaries the ledger keeps (B6)
DID_NOT_RUN = frozenset({"did_not_run", "lock_busy", "breaker", "kill_switch"})
EXIT = {"passed": 0, "failed": 1, "did_not_run": 2}
LANES: Mapping[str, Lane] = {"pip": PIP_LANE, "npm": NPM_LANE}
RELEASES: Mapping[str, Callable] = {"pip": pypi_releases, "npm": npm_releases}  # ruling R2


def _run_change(*a, **k) -> ChangeResult:
    from autohotfix.engine.change import run_change  # looked up when called

    return run_change(*a, **k)


def _probe(runner, unit):
    from autohotfix.pickup.probe import probe_unit  # looked up when called

    return probe_unit(runner, unit)


@dataclass(frozen=True)
class RunCtx:
    config_dir: Path
    state: Path
    keys_dir: Path | None  # per-host keys <keys_dir>/host-<id>.key (target.keys.key_for)
    known_hosts: Path
    make_runner: Callable[[Host, Path, Path], Runner]
    fetchers: Mapping[str, Fetcher]  # per lane kind: npm needs the packument cap
    now: Callable[[], datetime]
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    lanes: Mapping[str, Lane] = field(default_factory=lambda: dict(LANES))
    releases: Mapping[str, Callable] = field(default_factory=lambda: dict(RELEASES))
    change: Callable[..., ChangeResult] = _run_change
    probe: Callable = _probe
    apt: AptFns = field(default_factory=AptFns)  # plan / apply / rollback (engine/_run_apt.py)
    stale: StaleFns = field(default_factory=StaleFns)  # scan / pickup (engine/_run_stale.py)
    reboot: RebootFns = field(default_factory=RebootFns)  # reboot/fns.py: the plan and the change
    net: NetFns = field(default_factory=NetFns)  # safety nets (engine/_run_net.py, 0048)
    prune: PruneFns = field(default_factory=PruneFns)  # old rollback copies (_run_prune.py)
    secrets_dir: Path | None = None  # hypervisor secrets (0050); None: risky nets needs_you
    lock_timeout_s: float = 60.0
    key: Path | None = None  # one key for every host, instead of keys_dir (decision 0053 r5)
    osv_fetcher: Fetcher | None = None  # OSV (decision 0064); None: no vulnerability check
    osv: Osv | None = None  # set by run_once: ONE client (one memo) per pass
    # the apt check's OWN client (ruling R24): a failed apt lookup marks only this one failed,
    # so pip and npm are still checked; set together with `osv`
    osv_apt: Osv | None = None
    # open package holds (decision 0081 r4), read ONCE by run_once (and by `reboot`) before
    # any host; a held package is never previewed or installed. None = not read: every
    # planner and change refuses (did_not_run), never "nothing is held" (0021). Revert and
    # rollback never read them.
    pkg_holds: Mapping[Key, PkgHold] | None = None
    # open bad releases (decision 0082), read with the package holds; None = not read: every
    # planner and change refuses, as for package holds.
    bad_releases: Mapping[BadKey, BadRelease] | None = None
    progress: Path | None = None  # `run --progress`: host and lane for Activity (0081 r1)


@dataclass(frozen=True)
class RunReport:
    outcome: Outcome
    rows: tuple[RowPlan, ...]
    reason: str
    changes: tuple[RunChange, ...] = ()


def exit_code(report: RunReport) -> int:
    return EXIT[report.outcome]


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def run_once(ctx: RunCtx) -> RunReport:
    if bad := check_state(Path(ctx.state), Path(ctx.config_dir)):  # not ours: no row (0059)
        return RunReport("did_not_run", (), bad)
    try:
        store = Store(ctx.state)
    except Exception as e:  # noqa: BLE001
        return RunReport("did_not_run", (), f"cannot open the state DB: {_exc(e)}")
    try:
        return _run(ctx, store)
    finally:
        store.close()
        _run_progress.done(ctx)


def _run(ctx: RunCtx, store: Store) -> RunReport:
    now = ctx.now()
    st = RunState(tag_base=tag_base(now))
    try:
        _, cfg = load_live(ctx.config_dir)
    except ConfigError as e:
        return _finish(store, st, "did_not_run", f"config: {e}", [], None)
    except Exception as e:  # noqa: BLE001
        return _finish(store, st, "did_not_run", f"config: {_exc(e)}", [], None)
    on = cfg.global_.cve.enabled and ctx.osv_fetcher is not None  # decision 0064 r2

    def client() -> Osv | None:
        return Osv(ctx.osv_fetcher, cfg.global_.cve.osv_url) if on else None

    ctx = replace(
        ctx,
        osv=client(),
        osv_apt=client(),
        fetchers={k: MemoFetcher(f) for k, f in ctx.fetchers.items()},
    )  # 0004: one memo
    hosts = sorted((h for h in cfg.hosts if selected(h)), key=lambda h: h.id)  # 0058 r1
    try:
        kill = kill_switch(store)
        pauses(store, now)
        open_holds(store)
        open_needs_human(store)
        trip = breaker(store, cfg, now)
    except Exception as e:  # noqa: BLE001 - never "nothing is set" (Review Focus 2)
        return _finish(store, st, "did_not_run", f"cannot read the controls: {_exc(e)}", [], None)
    if kill is not None:
        why = f"kill switch set since {kill.since} by {kill.by}: {kill.reason} (decision 0034)"
        rows = [host_row(h.id, "kill_switch", why) for h in hosts]
        return _finish(store, st, "did_not_run", why, rows, asdict(kill))
    if trip is not None:
        st.breaker = asdict(trip)
        why = f"breaker tripped: {trip.reason}; resume it after review (decision 0025)"
        try:
            record_breaker_trip(store, cfg, now)
        except Exception as e:  # noqa: BLE001 - still stopped
            why += f"; trip not recorded: {_exc(e)}"
        rows = [host_row(h.id, "breaker", why) for h in hosts]
        return _finish(store, st, "did_not_run", why, rows, None)
    try:  # decision 0081 r4: an expired package hold is written once, then ignored
        expire(store, now)
        ctx = replace(ctx, pkg_holds=open_pkg_holds(store, now))
    except Exception as e:  # noqa: BLE001 - never "nothing is held" (decision 0021)
        why = f"cannot read package holds: {_exc(e)}"
        return _finish(store, st, "did_not_run", why, [], None)
    try:  # decision 0082: read once, like the package holds
        ctx = replace(ctx, bad_releases=open_bad_releases(store))
    except Exception as e:  # noqa: BLE001 - never "nothing is held" (decision 0021)
        why = f"cannot read bad releases: {_exc(e)}"
        return _finish(store, st, "did_not_run", why, [], None)
    rows: list[RowPlan] = []
    for h in hosts:
        _run_progress.note(ctx, h.id, "start")
        try:
            rows.extend(run_host(ctx, cfg, h, store, st))
        except Exception as e:  # noqa: BLE001 - run_host catches its own; belt and braces
            rows.append(host_row(h.id, "did_not_run", f"unexpected error: {_exc(e)}"))
    if st.reboot_needs:  # after every host pass (decision 0031)
        rows = merge_rows(rows, reboot_phase(ctx, cfg, st.reboot_needs, store, st))
    outcome, reason = _verdict(rows, st, len(hosts))
    return _finish(store, st, outcome, reason, rows, None)


def _verdict(rows: list[RowPlan], st: RunState, n_hosts: int) -> tuple[Outcome, str]:
    counts: dict[str, int] = {}
    for c in st.changes:
        counts[c.outcome] = counts.get(c.outcome, 0) + 1
    done = ", ".join(f"{v} {k}" for k, v in sorted(counts.items())) or "none"
    tally = f"{n_hosts} hosts, {len(rows)} rows, changes: {done}"
    if st.failed or counts.get("failed"):
        first = st.failed[0] if st.failed else "a change failed"
        return "failed", f"{tally}; {first}"
    bad = next((r for r in rows if r.status in DID_NOT_RUN), None)
    if bad is not None:
        where = " ".join(x for x in (bad.host, bad.tree, bad.name) if x)
        return "did_not_run", f"{tally}; {where}: {bad.why}"
    return "passed", tally


def _finish(
    store: Store, st: RunState, outcome: Outcome, reason: str, rows: list, kill: dict | None
) -> RunReport:
    summary = {
        "outcome": outcome,
        "reason": reason,
        "kill_switch": kill or st.kill_switch,
        "breaker": st.breaker,
        "rows": [asdict(r) for r in rows],
        "changes": [asdict(c) for c in st.changes],
        "read_trees": sorted([h, t] for h, t in st.read_trees),  # 0081 r5
    }
    try:
        store.append_run_summary(summary, RUN_SUMMARY_KEEP)
    except Exception as e:  # noqa: BLE001 - after a possible write: failed (0021, 0040)
        wrote = any(c.outcome != "did_not_run" for c in st.changes)
        outcome = "failed" if wrote or outcome == "failed" else "did_not_run"
        reason = f"{reason}; run summary not recorded: {_exc(e)}"
    return RunReport(outcome, tuple(rows), reason, tuple(st.changes))
