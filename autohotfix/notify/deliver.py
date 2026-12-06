# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What is due on each channel, and the ledger record of what was sent (decision 0063).

`due` is pure over the ledger: per channel and key, the "last event" is the newest
`notify_sent` row (by ledger id) for that channel and key. An open alert whose last event is
not `alert`, or whose last alert is at least `REPEAT` old, is due as an `alert`; a key no
longer open whose last event is `alert` is due as `recovered`, titled `<title>: RECOVERED`,
unless `_recovery.held_back` holds it: its source could not be read this pass (a
`source_failed/<source>` alert, 0021: not cleared, only unknown) or it is `covered` (still open
under another key). A held key keeps its last event `alert`, so it recovers once really cleared.
`notify_failed` rows never move the window and never count as sent, so a failed send is due
again on the next pass. An email that some recipients took and others refused is `notify_sent`
naming both (launch review r7): it moves the window, so the others are not re-sent every pass. At most `CAP` sends per channel per pass: alerts first (oldest
`since` first, `UNKNOWN_SINCE` oldest of all, then by key), then recovered; the rest are
returned as `deferred`, never dropped. Channel identity is its name: a removed channel gets
nothing, a renamed one is new. `record` writes `notify_sent` / `notify_failed` with no host id
(a key names its host only by convention, so none is derived) and only `why`, never a body.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from autohotfix.config.model import Channel
from autohotfix.notify import Alert
from autohotfix.notify._recovery import held_back, is_held
from autohotfix.notify.alerts import UNKNOWN_SINCE
from autohotfix.state.store import LedgerRow, Store

REPEAT = timedelta(hours=23)
CAP = 20
SENT = "notify_sent"
FAILED = "notify_failed"
Event = Literal["alert", "recovered", "test", "notice"]  # "test": `notify test` only, never sent


@dataclass(frozen=True)
class Send:
    channel: str
    key: str
    event: Event
    title: str
    body: str
    since: str
    priority: str


def _at(row: LedgerRow) -> datetime | None:
    try:
        d = datetime.fromisoformat(row.at)
    except (TypeError, ValueError):
        return None
    return d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)


class SentUnreadable(Exception):
    """A `notify_sent` row that cannot be read: what was sent is unknown (0021), so a pass that
    reads it is did_not_run, never "nothing due" or a duplicate alert."""

    def __init__(self, row_id: int) -> None:
        super().__init__(f"unreadable notify_sent row {row_id}")
        self.row_id = row_id


def _readable(p: object) -> bool:
    return isinstance(p, dict) and all(
        isinstance(p.get(k), str) for k in ("channel", "key", "event", "title")
    )


def _last_sent(store: Store) -> dict[tuple[str, str], LedgerRow]:
    last: dict[tuple[str, str], LedgerRow] = {}
    for r in store.ledger(kinds=(SENT,)):  # ordered by id: a later row replaces an earlier one
        if not _readable(r.payload):
            raise SentUnreadable(r.id)
        last[(r.payload["channel"], r.payload["key"])] = r
    return last


def _alert_order(a: Alert) -> tuple[int, str, str]:
    return (
        0 if a.since == UNKNOWN_SINCE else 1,
        "" if a.since == UNKNOWN_SINCE else a.since,
        a.key,
    )


def _for_channel(
    name: str,
    alerts: dict[str, Alert],
    last: dict[tuple[str, str], LedgerRow],
    now: datetime,
    held: frozenset[str],
    notices: Iterable[Alert] = (),
) -> list[Send]:
    alert_sends: list[tuple[Alert, Send]] = []
    for key, a in alerts.items():
        row = last.get((name, key))
        if row is not None and row.payload.get("event") == "alert":
            sent_at = _at(row)
            if sent_at is not None and now - sent_at < REPEAT:
                continue  # an unreadable time is treated as due: alert too often, never silent
        alert_sends.append((a, Send(name, key, "alert", a.title, a.body, a.since, a.priority)))
    alert_sends.sort(key=lambda t: _alert_order(t[0]))
    recovered = []
    for (ch, key), row in sorted(last.items(), key=lambda kv: kv[0][1]):
        if ch != name or key in alerts or row.payload.get("event") != "alert":
            continue
        if is_held(key, held):
            continue  # its source was not read, or it is still open under another key
        was = str(row.payload.get("title", ""))
        body = f"cleared at {now.isoformat(timespec='seconds')}; was: {was}"
        recovered.append(Send(name, key, "recovered", f"{was}: RECOVERED", body, "", "low"))
    # A notice is one-shot: due on a channel until a `notify_sent` row names its key there; never
    # repeated and never recovered (a notice's last event is not `alert`). Last, so it never
    # displaces an alert under CAP.
    notes = [
        Send(name, n.key, "notice", n.title, n.body, n.since, n.priority)
        for n in notices
        if (name, n.key) not in last
    ]
    return [s for _, s in alert_sends] + recovered + notes


def due(
    store: Store,
    channels: tuple[Channel, ...],
    alerts: dict[str, Alert],
    now: datetime,
    *,
    covered: frozenset[str],
    notices: Iterable[Alert] = (),
) -> tuple[list[Send], list[Send]]:
    """Return `(to_send, deferred)` (decision 0063 r1, r3, r6). No RECOVERED for a key of a
    source that failed this pass, nor for a `covered` key (decisions 0061, 0021). `notices` are one-shot (0080 r1): each is due per channel
    until a `notify_sent` row for its key exists there."""
    last = _last_sent(store)
    held = held_back(alerts, covered)
    notices = tuple(notices)
    to_send: list[Send] = []
    deferred: list[Send] = []
    for ch in channels:
        sends = _for_channel(ch.name, alerts, last, now, held, notices)
        to_send += sends[:CAP]
        deferred += sends[CAP:]
    return to_send, deferred


def record(
    store: Store,
    send: Send,
    accepted: bool,
    why: str,
    *,
    delivered: tuple[str, ...] = (),
    refused: tuple[str, ...] = (),
) -> None:
    """Append `notify_sent` (accepted) or `notify_failed` (decision 0063 r2). A partial email
    delivery (launch review r7) is `notify_sent` with `why`, `delivered_to` and `refused`: the
    recipients who got it, so its 23 h window moves and they are not sent it every pass."""
    base = {"key": send.key, "channel": send.channel, "event": send.event}
    if accepted and refused:
        part = {"why": why, "delivered_to": list(delivered), "refused": list(refused)}
        store.ledger_append(SENT, None, base | {"title": send.title} | part)
    elif accepted:
        store.ledger_append(SENT, None, base | {"title": send.title})
    else:
        store.ledger_append(FAILED, None, base | {"why": why})
