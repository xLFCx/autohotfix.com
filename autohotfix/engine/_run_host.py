# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One host of `run` (engine/run.py): key check, the host lock, and INSIDE the lock the
pause/hold/needs-human reads, the plan (`_run_plan`), `mark_seen`, `place`, and the changes.

- Key `D/<host_id>`: a regular file, mode 0600, owned by the running user; otherwise the
  host is did_not_run and no runner is made (decision 0044).
- Inside the lock the kill switch and the breaker are read again: set or tripped mid-run
  (by this run or another writer), they stop this and every later host (0025, 0034).
- The lock (decision 0032) is taken before the hold check, so a hold opened by another
  writer is seen. A busy lock is `lock_busy`: nothing is read from or written to the host.
- apt and the stale scan (`_run_os.plan_into`) join the plan after pip/npm, so every
  disruptive row of the host goes into ONE `place()` call (decision 0030, ruling R2).
- The changes: `_run_change.run_changes`; then prune (`_run_prune.prune_host`, 0048 rule 6)
  unless the kill switch or breaker stopped the run.
- Last, when this run's apt plan completed and nothing raised: the host's `apt_outcome` row
  (`_apt_outcome`, decision 0080 r5, ruling R16). A write error is `failed`, like evidence.
"""

from __future__ import annotations

import os
import stat
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from autohotfix.config.model import Config, Host
from autohotfix.engine import _apt_outcome as apt_outcome
from autohotfix.engine import _run_cve
from autohotfix.engine._run_apt import label_rows
from autohotfix.engine._run_change import WAIVERS, RunState, check_stops, run_changes, unstarted
from autohotfix.engine._run_cve_text import final_note
from autohotfix.engine._run_os import OS, plan_into
from autohotfix.engine._run_plan import HostPlan, plan_host
from autohotfix.engine._run_prune import prune_host
from autohotfix.engine._run_watch import narrow, under_watch
from autohotfix.engine.record import record_result
from autohotfix.engine.schedule import RowPlan, Status, place
from autohotfix.state.controls import paused
from autohotfix.state.holds import open_holds
from autohotfix.state.lock import LockTimeout, host_lock
from autohotfix.state.needs_human import open_needs_human
from autohotfix.state.seen import mark_seen, seen_keys
from autohotfix.state.store import Store
from autohotfix.target.keys import key_for
from autohotfix.target.runner import TargetUnreachable


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def host_row(host: str, status: Status, why: str) -> RowPlan:
    return RowPlan(host, "", "", None, None, status, why, None)


def key_problem(path: Path) -> str:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "missing"
    except OSError as e:
        return f"cannot stat: {e.strerror}"
    if not stat.S_ISREG(st.st_mode):
        return "not a regular file"
    if stat.S_IMODE(st.st_mode) != 0o600:
        return f"mode {stat.S_IMODE(st.st_mode):04o} is not 0600"
    if st.st_uid != os.getuid():
        return f"owned by uid {st.st_uid}, not the running user"
    return ""


def run_host(ctx, cfg: Config, host: Host, store: Store, st: RunState) -> list[RowPlan]:
    if st.stop is not None:
        return [host_row(host.id, *st.stop)]
    try:
        key = key_for(host, ctx.key, ctx.keys_dir)
    except TargetUnreachable as e:  # no key: nothing is sent (decision 0021)
        return [host_row(host.id, "did_not_run", e.stderr)]
    if bad := key_problem(key):
        return [host_row(host.id, "did_not_run", f"key file {key}: {bad} (decision 0044)")]
    with ExitStack() as stack:
        try:
            stack.enter_context(
                host_lock(ctx.state, host.id, ctx.lock_timeout_s, ctx.sleep, ctx.clock)
            )
        except LockTimeout:
            why = f"host lock busy: another writer is running on {host.id} (decision 0032)"
            return [host_row(host.id, "lock_busy", why)]
        except (OSError, ValueError) as e:
            return [host_row(host.id, "did_not_run", f"host lock: {_exc(e)}")]
        started = len(st.changes)
        try:
            return _locked(ctx, cfg, host, store, st, key)
        except Exception as e:  # noqa: BLE001 - never a traceback; after a change: failed
            why = f"unexpected error: {_exc(e)}"
            if len(st.changes) > started:
                st.failed.append(f"{host.id}: {why}")
                return [host_row(host.id, "refused", f"{why} after a change ran")]
            return [host_row(host.id, "did_not_run", why)]


def _locked(ctx, cfg: Config, host: Host, store: Store, st: RunState, key: Path):
    now = ctx.now()
    check_stops(store, cfg, now, st, f"at the lock of {host.id}")
    if st.stop is not None:
        return [host_row(host.id, *st.stop)]
    try:
        pause = paused(cfg, store, host.id, now)
        hold = open_holds(store).get(host.id)
        nh = [n for n in open_needs_human(store) if n.host == host.id]
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is set: no more writes
        st.stop = ("did_not_run", f"cannot read the controls mid-run: {_exc(e)}")
        return [host_row(host.id, *st.stop)]
    if pause:
        return [host_row(host.id, "paused", f"{pause} (decision 0033)")]
    if hold is not None:
        why = f"host held since {hold.since}: {hold.reason} (decision 0026)"
        return [host_row(host.id, "held", why)]
    blocked = {
        n.tree: f"open needs-human result {n.tag} since {n.at}: ack it first (decision 0023)"
        for n in reversed(nh)
    }
    try:
        runner = ctx.make_runner(host, key, ctx.known_hosts)
    except Exception as e:  # noqa: BLE001
        return [host_row(host.id, "did_not_run", f"cannot make the runner: {_exc(e)}")]
    plan = plan_host(ctx, cfg, host, runner, blocked, now)
    plan_into(ctx, cfg, host, store, st, runner, now, plan)  # apt + stale, same place()
    if under_watch(host):  # only work that needs no pickup, no reboot need (decision 0058)
        narrow(plan, host, store, now)
    st.failed.extend(plan.failed)
    if plan.reboot_need is not None:  # the reboot phase after all hosts reads it (0031)
        st.reboot_needs[host.id] = plan.reboot_need
    for kind, payload in plan.evidence:  # 0040: keep what the preview did
        try:
            record_result(store, kind, host.id, payload | {"waivers": WAIVERS})
        except Exception as e:  # noqa: BLE001
            st.failed.append(f"{host.id}: preview evidence not recorded: {_exc(e)}")
    placed = _place(store, host, plan, now)
    if plan.failed:  # the host's state is suspect: start nothing on it
        why = "not started: a preview on this host changed the target (decision 0015)"
        placed = [unstarted(r, "did_not_run", why) for r in placed]
    done = run_changes(ctx, cfg, host, store, st, runner, plan, placed, OS)
    check_stops(store, cfg, ctx.now(), st, f"before prune on {host.id}")
    rows = label_rows(plan.apt, plan.rows + done)  # ruling R9: after every status rewrite
    if st.stop is not None:  # kill switch or breaker (read again): prune deletes nothing
        out = rows + [host_row(host.id, *st.stop)]
    else:
        keep_debs = host.id in st.reboot_needs  # ruling S: the reboot phase installs from them
        out = rows + prune_host(ctx, cfg, host, runner, store, ctx.now(), keep_debs)
    # A completed apt plan, and nothing raised (ruling R16). On a stale index only what is
    # pending is known: an empty list would read as "nothing pending" and clear the alert.
    if plan.apt is not None and (plan.apt.refreshed.ok or apt_outcome.pending(rows)):
        try:
            apt_outcome.record(store, host.id, rows, now, plan.apt_vulns, plan.apt_mode)
        except Exception as e:  # noqa: BLE001 - the alert keeps its previous state
            st.failed.append(f"{host.id}: apt outcome not recorded: {_exc(e)}")
    st.read_trees.extend((host.id, p) for p in sorted(plan.read))  # 0081 r5: the plan completed
    return out


def _place(store: Store, host: Host, plan: HostPlan, now: datetime) -> list[RowPlan]:
    try:
        stored = seen_keys(store, host.id)
        _run_cve.carry_failed(plan, stored, host.id)  # a failed OSV scan keeps queue age
        keep = {k for k in stored if k[1] in plan.carry_trees or k in plan.carry_keys} - plan.unseen
        seen = mark_seen(store, host.id, [*plan.keys, *sorted(keep)], now)
    except Exception as e:  # noqa: BLE001 - no queue position: start nothing
        why = f"cannot record the candidates (decision 0030): {_exc(e)}"
        return [replace(r, status="did_not_run", why=why) for r, _ in plan.admissible]
    rows = [(r, d, seen[(host.id, r.tree, r.name)]) for r, d in plan.admissible]
    out = []
    for r in place(host, rows, now):
        note = final_note(plan.notes.get((host.id, r.tree, r.name)), r)  # 0065 r2
        out.append(replace(r, why=f"{r.why}; {note}") if note else r)
    return out
