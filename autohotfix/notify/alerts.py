# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The open alerts, derived from the ledger and the controls on every pass (decision 0061).

Each source is its own function returning {key: Alert}; `derive` runs them all, sorted by
key. A source that raises becomes `source_failed/<source>` (0021: never "nothing to send"),
naming only the exception type and, for `ControlUnreadable`, its ledger row id: exception text
can carry a recorded value, so it is never shown. The other sources still run. `derive` also
returns `covered`: the `hold/<host>` keys of open holds folded into an open needs-human alert
this pass, so `deliver.due` does not send them RECOVERED (0063; they are not cleared). The
keys of a failed source are held back by `deliver.due` itself (`_recovery`, 0021).
`open_alerts` is `derive(...).alerts`.

Sources (priority): `needs_human/<host>/<tag>` (high, 0023), `breaker` (high, a RECORDED trip,
0025), `hold/<host>` (high, 0026; skipped when its tag is an open needs-human tag on that host),
`did_not_run/<host>`, `did_not_run/run`, `no_run` (`_run_sources`), `vulnerability_lookup`
(`_vuln_source`, default), `kill_switch` (low, 0034),
`observe/<host>` (an `observe_failed` row with no later `observe_recovered`, at least
`OBSERVE_AFTER` old, for a host in the live config, 0056). "Later" is by ledger row id.
Not alerted: needs-you rows, watch rows, paused hosts, skipped rows.

Bodies name the command that closes the alert with its real flags; paths the alert cannot
know are placeholders (`<state>`, `<config-dir>`), who and why are `<who>` / `<why>`. Host ids
and tags appear, never addresses or config values (a tree path is not shown).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from autohotfix.config.model import Config
from autohotfix.notify import BODY_MAX, TITLE_MAX, Alert, build
from autohotfix.notify._run_sources import NO_RUN_AFTER, did_not_run, no_run, row_at
from autohotfix.notify._vuln_source import vulnerability_lookup
from autohotfix.observe.sample import FAILED, RECOVERED
from autohotfix.state.controls import ControlUnreadable, kill_switch
from autohotfix.state.holds import open_holds
from autohotfix.state.needs_human import open_needs_human, recorded_trip
from autohotfix.state.store import Store

__all__ = [
    "BODY_MAX",
    "NO_RUN_AFTER",
    "OBSERVE_AFTER",
    "TITLE_MAX",
    "Alert",
    "Derived",
    "derive",
    "open_alerts",
]

OBSERVE_AFTER = timedelta(minutes=30)
_WHO = "--by <who> --reason <why>"
_EXPLAIN = "autohotfix explain --config-dir <config-dir> --state <state>"


def needs_human(store: Store) -> dict[str, Alert]:
    out = {}
    for n in open_needs_human(store):
        key = f"needs_human/{n.host}/{n.tag}"
        ran = "yes" if n.all_checks_ran else "no"
        reason = f"change {n.tag} ended {n.outcome}; all checks ran: {ran}"
        close = f"autohotfix needs-human ack --state <state> --host {n.host} --tag {n.tag} {_WHO}"
        out[key] = build(key, "needs-human", n.host, reason, n.at, close, "high")
    return out


def breaker(store: Store) -> dict[str, Alert]:
    trip = recorded_trip(store)
    if trip is None:
        return {}
    close = f"autohotfix breaker resume --state <state> --config-dir <config-dir> {_WHO}"
    return {
        "breaker": build("breaker", "breaker tripped", "", trip.reason, trip.since, close, "high")
    }


def _holds(store: Store) -> tuple[dict[str, Alert], frozenset[str]]:
    """The hold alerts, and the keys of open holds folded into a needs-human alert."""
    try:  # the tags a needs-human alert already reports; unreadable: alert every hold
        said = {(n.host, n.tag) for n in open_needs_human(store)}
    except Exception:  # noqa: BLE001 - reported as source_failed/needs_human
        said = set()
    out, folded = {}, set()
    for host, h in open_holds(store).items():
        if h.tag is not None and (host, h.tag) in said:
            folded.add(f"hold/{host}")
            continue
        close = f"autohotfix hold release --state <state> --host {host} {_WHO}"
        out[f"hold/{host}"] = build(f"hold/{host}", "hold", host, h.reason, h.since, close, "high")
    return out, frozenset(folded)


def hold(store: Store) -> dict[str, Alert]:
    return _holds(store)[0]


def kill(store: Store) -> dict[str, Alert]:
    flag = kill_switch(store)
    if flag is None:
        return {}
    reason = f"set by {flag.by}: {flag.reason}"
    close = f"autohotfix kill clear --state <state> {_WHO}"
    return {
        "kill_switch": build("kill_switch", "kill switch set", "", reason, flag.since, close, "low")
    }


def observe(store: Store, cfg: Config, now: datetime) -> dict[str, Alert]:
    failed = {}
    for r in store.ledger():
        if r.kind not in (FAILED, RECOVERED):
            continue
        if not isinstance(r.host_id, str) or not r.host_id:
            raise ControlUnreadable(r.id, f"{r.kind} without host_id")
        if r.kind == RECOVERED:
            failed.pop(r.host_id, None)
        else:
            failed.setdefault(r.host_id, r)  # the first failure of the open streak
    live = {h.id for h in cfg.hosts}
    out = {}
    for host, r in sorted(failed.items()):
        if host not in live or now - row_at(r) < OBSERVE_AFTER:
            continue
        why = r.payload.get("reason") if isinstance(r.payload, dict) else None
        reason = why if isinstance(why, str) and why else "observe sample failed"
        close = f"check the host: {_EXPLAIN} --host {host}; a good sample clears it"
        out[f"observe/{host}"] = build(
            f"observe/{host}", "observe failing on", host, reason, r.at, close, "default"
        )
    return out


_Found = dict[str, Alert] | tuple[dict[str, Alert], frozenset[str]]  # (alerts, covered)
_Source = Callable[[Store, Config, datetime], _Found]
SOURCES: tuple[tuple[str, _Source], ...] = (
    ("needs_human", lambda s, c, n: needs_human(s)),
    ("breaker", lambda s, c, n: breaker(s)),
    ("hold", lambda s, c, n: _holds(s)),
    ("did_not_run", lambda s, c, n: did_not_run(s)),
    ("no_run", lambda s, c, n: no_run(s, n)),
    ("kill_switch", lambda s, c, n: kill(s)),
    ("observe", observe),
    ("vulnerability_lookup", lambda s, c, n: vulnerability_lookup(s)),
)


UNKNOWN_SINCE = "unknown"  # a failure with no recorded time: fixed, so the alert is stable


def _row_at(store: Store, row_id: int) -> str:
    """The offending row's recorded `at`, or UNKNOWN_SINCE when it cannot be looked up."""
    try:
        at = next((r.at for r in store.ledger() if r.id == row_id), None)
    except Exception:  # noqa: BLE001 - the lookup is best effort; the alert still goes out
        return UNKNOWN_SINCE
    return at if isinstance(at, str) and at else UNKNOWN_SINCE


def _failed(store: Store, name: str, e: Exception) -> Alert:
    """Only the type and a ControlUnreadable's row id: never the exception's text (0044).
    `since` is that row's recorded `at`, else UNKNOWN_SINCE: never the pass's own time, so the
    same failure gives the same alert on every pass."""
    reason = f"the {name} source could not be read: {type(e).__name__}"
    since = UNKNOWN_SINCE
    if isinstance(e, ControlUnreadable) and isinstance(e.row_id, int):
        reason += f" (ledger row {e.row_id})"
        since = _row_at(store, e.row_id)
    key = f"source_failed/{name}"
    close = f"check the state DB and config: {_EXPLAIN}"
    return build(key, "cannot read alert source", name, reason, since, close, "default")


@dataclass(frozen=True)
class Derived:
    alerts: dict[str, Alert]
    covered: frozenset[str]  # still open, reported under another key: never RECOVERED (0063)


def derive(store: Store, cfg: Config, now: datetime) -> Derived:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    out: dict[str, Alert] = {}
    covered: set[str] = set()
    for name, source in SOURCES:
        try:
            found = source(store, cfg, now)
        except Exception as e:  # noqa: BLE001 - every failure is an alert, never silence
            out[f"source_failed/{name}"] = _failed(store, name, e)
            continue
        if isinstance(found, tuple):
            found, more = found
            covered |= more
        out.update(found)
    return Derived(dict(sorted(out.items())), frozenset(covered))


def open_alerts(store: Store, cfg: Config, now: datetime) -> dict[str, Alert]:
    return derive(store, cfg, now).alerts
