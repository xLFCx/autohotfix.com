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
- a net with a `safety_net_pruned` row is never deleted again;
- ruling I: while the host has an open hold NOTHING is deleted; every net is a `needs_you` row
  "net <ref> kept, pruned after `hold release`";
- ruling J: a `safety_net_lost` row is closed by a later `needs_human_ack` of its tag (no row,
  no delete); one recorded under another config fingerprint gets one new attempt.

A complete net is deleted (reason retention) only when its change's result row passed with
every check run (or was did_not_run, or refused before any write, with nothing sent), it is at
least `global.snapshot_retention_h` old, the host has no open hold and no open needs-human.
Ruling H: a change that ended otherwise is eligible once its needs-human was acked after its
result row, with the retention period counted from the ack. It
is kept, as a `needs_you` row naming the revert command, when the change is needs-human or
ended otherwise, the host is held or has an open needs-human, or no result row exists yet; it
is kept silently while it is younger than the retention period.

The apt rollback copies in `DEB_CACHE` older than the retention period are deleted (`debs`)
on a host with no open hold, no open needs-human and no reboot need this run (ruling S:
`keep_debs`, the reboot phase installs from them after the host pass). Prune never reverts
anything.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from autohotfix.config.model import Config, Host
from autohotfix.engine._run_net import SAFETY_NET, SAFETY_NET_INTENT
from autohotfix.engine._run_prune_debs import DEB_CACHE, DEB_TREE, PruneFns, deb_argv, prune_debs
from autohotfix.engine._run_prune_net import (
    LOST,
    PRUNED,
    _exc,
    fingerprint,
    lost_why,
    remove,
    row,
)
from autohotfix.engine.schedule import RowPlan
from autohotfix.state.holds import STARTED, open_holds
from autohotfix.state.needs_human import ACK, _before_write, _is_result, open_needs_human
from autohotfix.state.store import LedgerRow, Store

__all__ = ["DEB_CACHE", "PruneFns", "deb_argv", "prune_debs", "prune_host"]


@dataclass
class _Ledger:
    nets: list[dict] = field(default_factory=list)  # safety_net payloads, ledger order
    at: dict[int, str] = field(default_factory=dict)  # id(payload) -> its row's `at`
    intents: list[dict] = field(default_factory=list)
    pruned: set[tuple] = field(default_factory=set)  # (tag, ref)
    lost: dict[tuple, LedgerRow] = field(default_factory=dict)  # (tag, ref) -> its last row
    started: set = field(default_factory=set)
    results: dict[str, LedgerRow] = field(default_factory=dict)  # tag -> its last result row
    acks: dict[str, LedgerRow] = field(default_factory=dict)  # tag -> its last ack row


def _read(rows: list[LedgerRow]) -> _Ledger:
    led = _Ledger()
    for r in rows:
        p = r.payload if isinstance(r.payload, dict) else {}
        tag, led.at[id(p)] = p.get("tag"), r.at
        if r.kind == SAFETY_NET:
            led.nets.append(p)
        elif r.kind == SAFETY_NET_INTENT:
            led.intents.append(p)
        elif r.kind == PRUNED:
            led.pruned.add((tag, p.get("ref")))
        elif r.kind == LOST:
            led.lost[(tag, p.get("ref"))] = r
        elif r.kind == STARTED:
            led.started.add(tag)
        elif r.kind == ACK and isinstance(tag, str):
            led.acks[tag] = r
        elif _is_result(r) and p.get("mode") != "preview":
            led.results[tag] = r
    return led


def _hint(host: Host, p: dict) -> str:
    ref = p.get("ref")
    if p.get("kind") == "snapshot":
        return f"to undo the change: `autohotfix revert show --host {host.id} --snapshot {ref}`"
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


def _unreadable(p: dict, net: bool) -> str | None:
    ok = isinstance(p.get("tag"), str) and isinstance(p.get("ref"), str)
    if ok and (not net or isinstance(p.get("incomplete"), bool)):
        return None
    what = "safety net" if net else "safety net intent"
    return f"{what} row {p!r:.200} is unreadable: kept; remove it by hand (decision 0048)"


def _since(led: _Ledger, p: dict, nh) -> tuple[str | None, str | None]:
    """(the `at` retention counts from, None) when the change no longer needs its net, else
    (None, why it is kept). Ruling H: a failed change whose needs-human was acked after its
    result row counts from the ack."""
    tag = p["tag"]
    res = led.results.get(tag)
    if res is None:
        return None, "no result recorded for the change yet"
    if _done(res.payload):
        return led.at.get(id(p), ""), None
    if any(n.tag == tag for n in nh):
        return None, "the change is needs-human"
    ack = led.acks.get(tag)
    if ack is not None and ack.id > res.id:
        return ack.at, None
    return None, f"the change ended {res.payload.get('outcome')}"


def _decide(host, led: _Ledger, p: dict, nh, now: datetime, hours: int):
    """One safety_net row: ("delete", reason), ("keep", why) or None (nothing to do)."""
    if bad := _unreadable(p, True):
        return "keep", bad
    tag, ref = p["tag"], p["ref"]
    if p["incomplete"] or tag not in led.started:
        return "delete", "incomplete"  # M6: no change_started, nothing was sent
    kept = f"safety net {ref} of change {tag} kept"
    since, why = _since(led, p, nh)
    if since is None:
        return "keep", f"{kept}: {why}; {_hint(host, p)} (decision 0048)"
    if nh:
        why = f"open needs-human result {nh[0].tag} on the host"
        return "keep", f"{kept}: {why}; {_hint(host, p)} (decision 0048)"
    if not _age_ok(since, now, hours):
        return None  # younger than the retention period: kept silently
    return "delete", "retention"


def _lost_row(host, led: _Ledger, p: dict, fp) -> tuple[bool, RowPlan | None]:
    """Ruling J: (skip this net, its row). A lost row is closed by a later needs_human_ack of
    its tag (no row, no delete); one recorded under another fingerprint gets one new try."""
    lost = led.lost.get((p.get("tag"), p.get("ref")))
    if lost is None:
        return False, None
    ack = led.acks.get(p.get("tag"))
    if ack is not None and ack.id > lost.id:
        return True, None
    if lost.payload.get("fp") != fp:
        return False, None  # the config moved since: one more attempt
    return True, row(host, str(p.get("ref")), "needs_you", lost_why(p))


def _plan(host, led: _Ledger, hold, nh, now: datetime, hours: int, fp):
    todo: list[tuple[dict, str, str]] = []  # (payload, reason, its row's `at`)
    rows: list[RowPlan] = []
    for p, orphan in [*((p, False) for p in led.nets), *((p, True) for p in _orphans(led))]:
        key = (p.get("tag"), p.get("ref"))
        if key in led.pruned:
            continue
        skip, lost = _lost_row(host, led, p, fp)
        if skip and lost is None:
            continue  # closed by an ack (ruling J)
        if hold is not None:  # ruling I: a held host loses nothing
            why = (f"host held since {hold.since}: {hold.reason}; net {p.get('ref')} kept, "
                   f"pruned after `hold release` (decision 0048)")  # fmt: skip
            if not orphan and p.get("incomplete") is False:
                why += f"; {_hint(host, p)}"
            rows.append(row(host, str(p.get("ref")), "needs_you", why))
            continue
        if lost is not None:  # ruling E: not tried again under the same fingerprint
            rows.append(lost)
            continue
        if orphan:
            if bad := _unreadable(p, False):
                rows.append(row(host, str(p.get("ref")), "needs_you", bad))
            else:
                todo.append((p, "incomplete", led.at.get(id(p), "")))
            continue
        got = _decide(host, led, p, nh, now, hours)
        if got is None:
            continue
        if got[0] == "delete":
            todo.append((p, got[1], led.at.get(id(p), "")))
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


def prune_host(ctx, cfg: Config, host: Host, runner, store: Store, now: datetime,
               keep_debs: bool = False):  # fmt: skip
    """Prune the host's nets and rollback copies (not the copies when `keep_debs`: the host
    has a reboot need this run); rows only for nets kept with a reason and for deletes that
    did not complete. Never raises."""
    try:
        led = _read(store.ledger(host.id))
        hold = open_holds(store).get(host.id)
        nh = [n for n in open_needs_human(store) if n.host == host.id]
    except Exception as e:  # noqa: BLE001 - cannot prove what may go: delete nothing
        return [row(host, "", "did_not_run", f"prune: cannot read the ledger: {_exc(e)}")]
    hours = cfg.global_.snapshot_retention_h
    try:
        todo, rows = _plan(host, led, hold, nh, now, hours, fingerprint(cfg, host))
        rows += remove(ctx, cfg, host, runner, store, todo, now)
    except Exception as e:  # noqa: BLE001
        return [row(host, "", "did_not_run", f"prune: unexpected error: {_exc(e)}")]
    if hold is None and not nh and not keep_debs:
        try:
            bad = ctx.prune.debs(runner, hours)
        except Exception as e:  # noqa: BLE001
            bad = _exc(e)
        if bad is not None:
            why = f"old apt rollback copies in {DEB_CACHE} not removed: {bad}; retried"
            rows.append(RowPlan(host.id, DEB_TREE, DEB_CACHE, None, None, "did_not_run", why,
                                None))  # fmt: skip
    return rows
