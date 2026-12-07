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
`did_not_run/<host>`, `did_not_run/run`, `no_run` (`_run_sources`), `apt_security/<host>`
(high, `urgent` with a priority package; a live-config host's newest `apt_outcome`, the record
of its newest COMPLETED apt plan, has a pending security update that did not apply, 0080 r5;
`_apt_source`: no outcome or one older than 7 days is unknown, its key covered, never
RECOVERED), `apt_unoffered/<host>` (high; the same outcome lists vulnerability fixes the host's
apt sources do not offer, 0064 r7; an outcome with no completed check is unknown too),
`vuln_unfixed/<host>` (high; the newest run summary has a row of the host with an `unfixed`
vulnerability, any status, or a `held_upstream` row with a fixable one held back; a package
hold never silences it, 0081 r5; `_vuln_unfixed`: no
summary, one older than 7 days, or only did_not_run rows is unknown), `vulnerability_lookup`
(`_vuln_source`, default), `kill_switch` (low, 0034),
`observe/<host>` (an `observe_failed` row with no later `observe_recovered`, at least
`OBSERVE_AFTER` old, for a host in the live config, 0056). "Later" is by ledger row id.
`appliance_address/<host>` (high, launch review B3): an imported host whose key line allows
only an address this machine no longer has (`importer.access.mismatched`); this machine's
addresses are read only when some live host has an import record (`OWN_ADDRESSES`, a seam).
Not alerted: needs-you rows, watch rows, paused hosts, skipped rows.

Bodies name the command that closes the alert with its real flags; paths the alert cannot
know are placeholders (`<state>`, `<config-dir>`), who and why are `<who>` / `<why>`. Host ids
and tags appear, never addresses or config values (a tree path is not shown).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from autohotfix._commands import EXPLAIN, breaker_resume, hold_release, kill_clear, needs_human_ack
from autohotfix.config.model import Config
from autohotfix.importer import access
from autohotfix.localrun import SubprocessRunner
from autohotfix.notify import BODY_MAX, TITLE_MAX, Alert, build
from autohotfix.notify._apt_source import apt_security, apt_unoffered
from autohotfix.notify._run_sources import NO_RUN_AFTER, did_not_run, no_run, row_at
from autohotfix.notify._vuln_source import vulnerability_lookup
from autohotfix.notify._vuln_unfixed import vuln_unfixed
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
_EXPLAIN = EXPLAIN


def needs_human(store: Store) -> dict[str, Alert]:
    out = {}
    for n in open_needs_human(store):
        key = f"needs_human/{n.host}/{n.tag}"
        ran = "yes" if n.all_checks_ran else "no"
        reason = f"change {n.tag} ended {n.outcome}; all checks ran: {ran}"
        close = needs_human_ack(n.host, n.tag)
        out[key] = build(key, "needs-human", n.host, reason, n.at, close, "high")
    return out


def breaker(store: Store) -> dict[str, Alert]:
    trip = recorded_trip(store)
    if trip is None:
        return {}
    close = breaker_resume()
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
        close = hold_release(host)
        out[f"hold/{host}"] = build(f"hold/{host}", "hold", host, h.reason, h.since, close, "high")
    return out, frozenset(folded)


def hold(store: Store) -> dict[str, Alert]:
    return _holds(store)[0]


def kill(store: Store) -> dict[str, Alert]:
    flag = kill_switch(store)
    if flag is None:
        return {}
    reason = f"set by {flag.by}: {flag.reason}"
    close = kill_clear()
    return {
        "kill_switch": build("kill_switch", "kill switch set", "", reason, flag.since, close, "low")
    }


def observe(store: Store, cfg: Config, now: datetime) -> dict[str, Alert]:
    failed = {}
    for r in store.ledger(kinds=(FAILED, RECOVERED)):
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


def _own_addresses() -> frozenset[str]:
    return access.own_addresses(SubprocessRunner())


OWN_ADDRESSES: Callable[[], frozenset[str]] = _own_addresses  # tests replace it
ADDRESS_REASON = (
    "the host's authorized_keys line allows the appliance's key only from the address the "
    "appliance had when the host was imported; the appliance no longer has that address, so the "
    "host refuses it and nothing runs there"
)
ADDRESS_CLOSE = (
    "re-key the host on the board (Setup, Host access: Re-key), or paste the line shown there "
    "into the host's authorized_keys; then keep the appliance's address fixed"
)


def appliance_address(store: Store, cfg: Config) -> dict[str, Alert]:
    rows = access.recorded(store)
    if not any(h.id in rows for h in cfg.hosts):
        return {}
    out = {}
    for m in access.mismatched(cfg, store, OWN_ADDRESSES()):
        key = f"appliance_address/{m.host}"
        out[key] = build(key, "address changed, key refused by", m.host, ADDRESS_REASON, m.since,
                         ADDRESS_CLOSE, "high")  # fmt: skip
    return out


_Found = dict[str, Alert] | tuple[dict[str, Alert], frozenset[str]]  # (alerts, covered)
_Source = Callable[[Store, Config, datetime], _Found]
SOURCES: tuple[tuple[str, _Source], ...] = (
    ("needs_human", lambda s, c, n: needs_human(s)),
    ("breaker", lambda s, c, n: breaker(s)),
    ("hold", lambda s, c, n: _holds(s)),
    ("did_not_run", lambda s, c, n: did_not_run(s)),
    ("apt_security", apt_security),  # decision 0080 r5, ruling R16
    ("apt_unoffered", apt_unoffered),  # decision 0064 r7 amended, 0080
    ("vuln_unfixed", vuln_unfixed),  # decision 0081 r5
    ("no_run", lambda s, c, n: no_run(s, n)),
    ("kill_switch", lambda s, c, n: kill(s)),
    ("observe", observe),
    ("vulnerability_lookup", lambda s, c, n: vulnerability_lookup(s)),
    ("appliance_address", lambda s, c, n: appliance_address(s, c)),  # launch review B3
)


UNKNOWN_SINCE = "unknown"  # a failure with no recorded time: fixed, so the alert is stable


def _row_at(store: Store, row_id: int) -> str:
    """The offending row's recorded `at`, or UNKNOWN_SINCE when it cannot be looked up."""
    try:
        row = store.ledger_row(row_id)
        at = None if row is None else row.at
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
    # still open under another key (0063), or unknown (`apt_security/<host>` /
    # `apt_unoffered/<host>` with no recent apt outcome or check, 0021): never RECOVERED
    covered: frozenset[str]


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
