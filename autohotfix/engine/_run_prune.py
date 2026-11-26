# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Prune safety nets and old apt rollback copies, in each host pass after its changes
(decision 0048 rule 6; the deletes themselves: `_run_prune_net`).

Which net rows count, per host and change tag (rulings F, G and M6):
- a `safety_net` row governs its tag; a `safety_net_intent` row for the same tag is superseded
  and ignored (every intent says incomplete: true, the net row says what really happened);
- an intent with NO `safety_net` row and NO `safety_net_pruned` row for its tag is an orphan
  (the take may have left something): deleted by its predicted ref at once, reason incomplete;
- a `safety_net` row with incomplete: true, or whose tag has no `change_started` row (the start
  record failed after the take: nothing was sent), is deleted at once, reason incomplete;
- a net with a `safety_net_pruned` row is never deleted again.

A complete net is deleted (reason retention) only when its change's result row passed with
every check run (or was did_not_run, or refused before any write, with nothing sent), it is at
least `global.snapshot_retention_h` old, the host has no open hold and no open needs-human. It
is kept, as a `needs_you` row naming the revert command, when the change is needs-human or
ended otherwise, the host is held or has an open needs-human, or no result row exists yet; it
is kept silently while it is younger than the retention period.

The apt rollback copies in `DEB_CACHE` older than the retention period are deleted (`debs`)
on a host with no open hold and no open needs-human. Prune never reverts anything.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from autohotfix.config.model import Config, Host
from autohotfix.engine._run_net import SAFETY_NET, SAFETY_NET_INTENT
from autohotfix.engine._run_prune_net import LOST, PRUNED, _exc, lost_why, remove, row
from autohotfix.engine.schedule import RowPlan
from autohotfix.state.holds import STARTED, open_holds
from autohotfix.state.needs_human import _before_write, _is_result, open_needs_human
from autohotfix.state.store import LedgerRow, Store
from autohotfix.target.runner import Runner

DEB_CACHE = "/var/cache/autohotfix/debs"
DEB_TREE = "rollback copies"


def deb_argv(retention_h: int) -> list[str]:
    return ["find", DEB_CACHE, "-maxdepth", "1", "-type", "f", "-name", "*.deb",
            "-mmin", f"+{retention_h * 60}", "-delete"]  # fmt: skip


def prune_debs(runner: Runner, retention_h: int) -> str | None:
    """Delete the rollback copies older than `retention_h`; None when done (or there is no
    cache directory), else why it did not complete."""
    try:
        there = runner.run(["test", "-d", DEB_CACHE], timeout=30.0)
        if there.timed_out or there.overflow or there.rc not in (0, 1):
            return f"test -d {DEB_CACHE} failed (rc {there.rc})"
        if there.rc == 1:
            return None  # no apt rollback copy was ever saved on this host
        res = runner.run(deb_argv(retention_h), timeout=120.0)
    except Exception as e:  # noqa: BLE001 - TargetUnreachable and friends: retried
        return _exc(e)
    if res.timed_out or res.overflow or res.rc != 0:
        tail = res.stderr.decode("utf-8", "replace").strip()[-200:]
        return f"find -delete failed (rc {res.rc}): {tail}"
    return None


@dataclass(frozen=True)
class PruneFns:
    """The prune functions `run` calls (`RunCtx.prune`); tests inject fakes."""

    debs: Callable[[Runner, int], str | None] = prune_debs


@dataclass
class _Ledger:
    nets: list[dict] = field(default_factory=list)  # safety_net payloads, ledger order
    at: dict[int, str] = field(default_factory=dict)  # id(payload) -> its row's `at`
    intents: list[dict] = field(default_factory=list)
    pruned: set[tuple] = field(default_factory=set)  # (tag, ref)
    lost: set[tuple] = field(default_factory=set)
    started: set = field(default_factory=set)
    results: dict = field(default_factory=dict)  # tag -> its last result payload


def _read(rows: list[LedgerRow]) -> _Ledger:
    led = _Ledger()
    for r in rows:
        p = r.payload if isinstance(r.payload, dict) else {}
        tag = p.get("tag")
        if r.kind == SAFETY_NET:
            led.nets.append(p)
            led.at[id(p)] = r.at
        elif r.kind == SAFETY_NET_INTENT:
            led.intents.append(p)
        elif r.kind == PRUNED:
            led.pruned.add((tag, p.get("ref")))
        elif r.kind == LOST:
            led.lost.add((tag, p.get("ref")))
        elif r.kind == STARTED:
            led.started.add(tag)
        elif _is_result(r) and p.get("mode") != "preview":
            led.results[tag] = p
    return led


def _hint(host: Host, p: dict) -> str:
    ref = p.get("ref")
    if p.get("kind") == "snapshot":
        return f"to undo the change: `autohotfix revert apply --host {host.id} --snapshot {ref}`"
    return f"to undo the change, restore {ref} from Proxmox by hand"


def _done(res: dict) -> bool:
    """The change ended so that its net is not needed: passed with every check, or nothing
    was sent (did_not_run, or a 0047 refusal before any write)."""
    if res.get("outcome") == "passed" and res.get("all_checks_ran") is True:
        return True
    sent = res.get("install_sent") is True or res.get("write_sent") is True
    return not sent and (res.get("outcome") == "did_not_run" or _before_write(res))


def _age_ok(at: str, now: datetime, hours: int) -> bool:
    try:
        t = datetime.fromisoformat(at)
    except (TypeError, ValueError):
        return False  # a timestamp the store did not write: never old enough
    t = t.replace(tzinfo=UTC) if t.tzinfo is None else t
    return now - t >= timedelta(hours=hours)


def _decide(host, led: _Ledger, p: dict, hold, nh, now: datetime, hours: int):
    """One safety_net row: ("delete", reason), ("keep", why) or None (nothing to do)."""
    tag, ref = p.get("tag"), p.get("ref")
    if (
        not isinstance(tag, str)
        or not isinstance(ref, str)
        or not isinstance(p.get("incomplete"), bool)
    ):
        return "keep", f"safety net row {p!r:.200} is unreadable: kept; remove it by hand"
    if p["incomplete"] or tag not in led.started:
        return "delete", "incomplete"  # M6: no change_started, nothing was sent
    kept = f"safety net {ref} of change {tag} kept"
    res = led.results.get(tag)
    if res is None:
        return "keep", f"{kept}: no result recorded for the change yet; {_hint(host, p)}"
    if not _done(res):
        state = ("the change is needs-human" if any(n.tag == tag for n in nh)
                 else f"the change ended {res.get('outcome')}")  # fmt: skip
        return "keep", f"{kept}: {state}; {_hint(host, p)} (decision 0048)"
    if hold is not None:
        return "keep", f"{kept}: host held since {hold.since}: {hold.reason}; {_hint(host, p)}"
    if nh:
        why = f"open needs-human result {nh[0].tag} on the host"
        return "keep", f"{kept}: {why}; {_hint(host, p)} (decision 0048)"
    if not _age_ok(led.at.get(id(p), ""), now, hours):
        return None  # younger than the retention period: kept silently
    return "delete", "retention"


def _plan(host, led: _Ledger, hold, nh, now: datetime, hours: int):
    todo: list[tuple[dict, str]] = []
    rows: list[RowPlan] = []
    for p, orphan in [*((p, False) for p in led.nets), *((p, True) for p in _orphans(led))]:
        key = (p.get("tag"), p.get("ref"))
        if key in led.pruned:
            continue
        if key in led.lost:  # ruling E: never tried again
            rows.append(row(host, str(p.get("ref")), "needs_you", lost_why(p)))
            continue
        if orphan:
            todo.append((p, "incomplete"))
            continue
        got = _decide(host, led, p, hold, nh, now, hours)
        if got is None:
            continue
        if got[0] == "delete":
            todo.append((p, got[1]))
        else:
            rows.append(row(host, str(p.get("ref")), "needs_you", got[1]))
    return todo, rows


def _orphans(led: _Ledger) -> list[dict]:
    """Rulings F/G: intents whose tag has no safety_net row and no safety_net_pruned row."""
    governed = {p.get("tag") for p in led.nets} | {t for t, _ in led.pruned}
    out: dict[tuple, dict] = {}  # one per (tag, ref)
    for p in led.intents:
        if p.get("tag") not in governed:
            out.setdefault((p.get("tag"), p.get("ref")), p)
    return list(out.values())


def prune_host(ctx, cfg: Config, host: Host, runner, store: Store, now: datetime):
    """Prune the host's nets and rollback copies; rows only for nets kept with a reason and
    for deletes that did not complete. Never raises."""
    try:
        led = _read(store.ledger(host.id))
        hold = open_holds(store).get(host.id)
        nh = [n for n in open_needs_human(store) if n.host == host.id]
    except Exception as e:  # noqa: BLE001 - cannot prove what may go: delete nothing
        return [row(host, "", "did_not_run", f"prune: cannot read the ledger: {_exc(e)}")]
    hours = cfg.global_.snapshot_retention_h
    try:
        todo, rows = _plan(host, led, hold, nh, now, hours)
        rows += remove(ctx, cfg, host, runner, store, todo)
    except Exception as e:  # noqa: BLE001
        return [row(host, "", "did_not_run", f"prune: unexpected error: {_exc(e)}")]
    if hold is None and not nh:
        try:
            bad = ctx.prune.debs(runner, hours)
        except Exception as e:  # noqa: BLE001
            bad = _exc(e)
        if bad is not None:
            why = f"old apt rollback copies in {DEB_CACHE} not removed: {bad}; retried"
            rows.append(RowPlan(host.id, DEB_TREE, DEB_CACHE, None, None, "did_not_run", why,
                                None))  # fmt: skip
    return rows
