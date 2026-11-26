# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The reboot phase of `run` (decisions 0029, 0030, 0031, 0049 rule 4), after every host pass.

Its input is `RunState.reboot_needs`: only needs whose planned row was `apply_in_window`
(`_run_reboot_plan`). Then:
1. A host with a change this run that failed, or passed without every check, is skipped
   (`queued`, naming the change); a held host is stopped at its turn (`host_stop`).
2. ONE group per run (`choose_group`): a host's group is `host.reboot_group`, else its id.
   The group whose oldest reboot row was seen earliest goes, a waiter of 72 h or more first
   (decision 0030); "seen" is the row's first_seen in `row_seen`, carried across runs that
   could not read it. A need with no first_seen has no queue position: did_not_run.
3. Up to `global.reboot_parallel` hosts of it, oldest first, ONE AFTER ANOTHER: each turn
   (`_run_reboot_turn.host_turn`) re-takes the lock, re-reads the stops, the holds and the
   reboot window, and verifies its host before the next starts. A turn that failed or left
   the host held stops the group: its later hosts are `queued` naming that change. A kill
   switch or tripped breaker read between hosts stops the phase (st.stop).
4. Every other group's hosts are `queued` "one reboot group per run".
`merge_rows` puts each host's phase row in place of its planned `apply_in_window` row, so a
host keeps ONE reboot row (decision 0049 rule 1). Never raises.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime

from autohotfix.config.model import Config, Host
from autohotfix.engine._run_change import RunState
from autohotfix.engine._run_reboot_plan import REBOOT, RebootNeed
from autohotfix.engine._run_reboot_turn import host_turn, reboot_row
from autohotfix.engine.schedule import QUEUE_RETRY, STARVED, RowPlan
from autohotfix.state.seen import first_seen
from autohotfix.state.store import Store

ONE_GROUP = "one reboot group per run (decision 0031)"


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def group_of(host: Host) -> str:
    return host.reboot_group or host.id


def choose_group(
    needs: Mapping[str, RebootNeed], seen: Mapping[str, datetime], cfg: Config, now: datetime
) -> tuple[str | None, list[RebootNeed]]:
    """(the group that goes this run, its first `reboot_parallel` needs, oldest first), or
    (None, []) when no need has a queue position. Pure."""
    hosts = {h.id: h for h in cfg.hosts}
    groups: dict[str, list[RebootNeed]] = {}
    for hid, need in needs.items():
        if hid in seen and hid in hosts:
            groups.setdefault(group_of(hosts[hid]), []).append(need)
    if not groups:
        return None, []
    cutoff = now - STARVED

    def key(g: str):
        oldest = min(seen[n.host] for n in groups[g])
        return (oldest > cutoff, oldest, g)  # 72 h waiters first, then the oldest (0030)

    chosen = min(groups, key=key)
    members = sorted(groups[chosen], key=lambda n: (seen[n.host], n.host))
    return chosen, members[: cfg.global_.reboot_parallel]


def _skipped(st: RunState, host_id: str) -> str | None:
    bad = next((c for c in st.changes if c.host == host_id and (c.outcome == "failed" or (
        c.outcome == "passed" and not c.all_checks_ran))), None)  # fmt: skip
    if bad is None:
        return None
    what = "failed" if bad.outcome == "failed" else "passed without every check run"
    return f"not started: change {bad.tag} on this host {what} this run (decision 0049 rule 4)"


def reboot_phase(ctx, cfg: Config, needs: Mapping[str, RebootNeed], store: Store,
                 st: RunState) -> list[RowPlan]:  # fmt: skip
    """One row per host in `needs` (module docstring)."""
    started = len(st.changes)
    try:
        return _phase(ctx, cfg, needs, store, st)
    except Exception as e:  # noqa: BLE001 - never a traceback; after a change: failed
        why = f"reboot phase: unexpected error: {_exc(e)}"
        if len(st.changes) > started:
            st.failed.append(why)
            return [reboot_row(h, "refused", f"{why} after a change ran") for h in sorted(needs)]
        return [reboot_row(h, "did_not_run", why) for h in sorted(needs)]


def _phase(ctx, cfg: Config, needs, store: Store, st: RunState) -> list[RowPlan]:
    now = ctx.now()
    hosts = {h.id: h for h in cfg.hosts}
    retry = (now + QUEUE_RETRY).astimezone(UTC).isoformat(timespec="seconds")
    out: dict[str, RowPlan] = {}
    eligible: dict[str, RebootNeed] = {}
    for hid, need in sorted(needs.items()):
        if hid not in hosts:
            out[hid] = reboot_row(hid, "did_not_run", "host is no longer in the config")
        elif (why := _skipped(st, hid)) is not None:
            out[hid] = reboot_row(hid, "queued", why, retry)
        else:
            eligible[hid] = need
    seen: dict[str, datetime] = {}
    for hid in eligible:
        try:
            seen[hid] = first_seen(store, hid)[(hid, REBOOT, REBOOT)]
        except KeyError:
            out[hid] = reboot_row(hid, "did_not_run", "no queue position: the reboot row's "
                                  "waiting-since was not recorded (decision 0030)")  # fmt: skip
        except Exception as e:  # noqa: BLE001 - cannot order the groups: start none of it
            out[hid] = reboot_row(hid, "did_not_run", f"cannot read the reboot row's "
                                  f"waiting-since (decision 0030): {_exc(e)}")  # fmt: skip
    gid, chosen = choose_group({h: n for h, n in eligible.items() if h in seen}, seen, cfg, now)
    stop: str | None = None
    for need in chosen:
        if stop is not None:
            out[need.host] = reboot_row(need.host, "queued", stop, retry)
            continue
        turn = host_turn(ctx, cfg, hosts[need.host], store, st, lambda runner, n=need: n)
        out[need.host] = turn.row
        if turn.verdict in ("failed", "held"):
            stop = (f"not started: change {turn.tag} on {need.host} in reboot group {gid} "
                    f"{turn.verdict}; the group stops (decision 0049 rule 4)")  # fmt: skip
    limit = cfg.global_.reboot_parallel
    for hid in seen:
        if hid in out:
            continue
        if group_of(hosts[hid]) == gid:
            why = (f"reboot group {gid} reboots at most {limit} host(s) per run "
                   "(global.reboot_parallel)")  # fmt: skip
        else:
            why = f"{ONE_GROUP}: group {gid} goes first"
        out[hid] = reboot_row(hid, "queued", why, retry)
    return [out[h] for h in sorted(out)]


def merge_rows(rows: list[RowPlan], phase: list[RowPlan]) -> list[RowPlan]:
    """Each host's phase row in place of its planned `apply_in_window` reboot row."""
    by = {r.host: r for r in phase}
    out = []
    for r in rows:
        if r.tree == REBOOT and r.status == "apply_in_window" and r.host in by:
            out.append(by.pop(r.host))
        else:
            out.append(r)
    return out + [by[h] for h in sorted(by)]
