# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One `notify send` pass, `notify test` and `notify status` (decision 0063 r4-r8).

`send_once` runs the state gate (`check_state` with the config dir: decision 0059 pairing),
loads the live config, takes the `_notify` lock (0063 r4, beside the host locks of 0032) with
no wait, derives the open alerts, sends what `deliver.due` returns and records each send only
after the transport returned (0063 r2). A state, config or lock problem, or a failure to
derive the alerts, is `did_not_run` (0021), never "nothing to send". A send that fails is
`failed` and recorded as `notify_failed` (an email that some recipients took is recorded as
`notify_sent` naming who got it and is listed under failed: launch review r7); an exception that is not `SendFailed` is recorded by
its type name only (0044). `ctx.transport` None means `transports.send`, looked up when each
send runs, never bound as a default. `notify test` appends `notify_test` and never touches the
`notify_sent` window; `status` reads the DB through a read-only connection.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from autohotfix.config import load_live
from autohotfix.config.model import Channel
from autohotfix.notify import alerts, deliver, transports
from autohotfix.notify._notice_source import notices
from autohotfix.state import check as _check
from autohotfix.state.lock import NOTIFY_LOCK, LockTimeout, named_lock
from autohotfix.state.readonly import StateTooOld, open_read_only
from autohotfix.state.store import Store

NO_CHANNELS = "no channels configured: nothing alerts"
TEST_KIND = "notify_test"
LOCK_TIMEOUT_S = 0.0  # one try: the next 15-minute pass picks up what this one skipped
Transport = Callable[[Channel, deliver.Send, "Path | None", str], None]


@dataclass(frozen=True)
class NotifyCtx:
    config_dir: Path
    state: Path
    secrets_dir: Path | None
    now: Callable[[], datetime]
    transport: Transport | None = None  # None: `transports.send`, looked up per send
    check: Callable[[Path, Path | None], str] | None = None  # None: `check.check_state`


@dataclass(frozen=True)
class NotifyReport:
    outcome: str  # passed | failed | did_not_run
    reason: str
    sent: tuple[dict, ...] = ()
    failed: tuple[dict, ...] = ()
    deferred: tuple[dict, ...] = ()


class _NotRun(Exception):
    pass


def _gate(ctx: NotifyCtx):
    """The live config, after the state gate. Raises _NotRun with the reason."""
    check = ctx.check if ctx.check is not None else _check.check_state
    if bad := check(Path(ctx.state), Path(ctx.config_dir)):
        raise _NotRun(bad)
    try:
        return load_live(ctx.config_dir)[1]
    except Exception as e:  # noqa: BLE001 - ConfigError or an unreadable dir: did_not_run
        raise _NotRun(f"config: {type(e).__name__}: {e}") from None


def _attempt(
    ctx: NotifyCtx, ch: Channel, send: deliver.Send, at: str
) -> tuple[str, transports.PartlySent | None]:
    """('', None) when accepted, else (why, the partial delivery when some recipients got it).
    Never raises for a transport failure."""
    fn = ctx.transport if ctx.transport is not None else transports.send
    try:
        fn(ch, send, ctx.secrets_dir, at)
    except transports.PartlySent as e:
        return e.why or "send failed", e
    except transports.SendFailed as e:
        return e.why or "send failed", None
    except Exception as e:  # noqa: BLE001 - only the type leaves (0044)
        return f"transport error ({type(e).__name__})", None
    return "", None


def _deliver(ctx: NotifyCtx, ch: Channel, send: deliver.Send, at: str) -> str:
    """'' when accepted, else the why (a partial delivery is not accepted)."""
    return _attempt(ctx, ch, send, at)[0]


def _id(s: deliver.Send) -> dict:
    return {"channel": s.channel, "key": s.key, "event": s.event}


def _pass(ctx: NotifyCtx, store: Store, cfg) -> NotifyReport:
    now = ctx.now()
    try:
        found = alerts.derive(store, cfg, now)
        names = [ch.name for ch in cfg.global_.notify]
        to_send, deferred = deliver.due(
            store,
            cfg.global_.notify,
            found.alerts,
            now,
            covered=found.covered,
            notices=notices(store, names),
        )
    except deliver.SentUnreadable as e:
        return NotifyReport("did_not_run", str(e))
    except Exception as e:  # noqa: BLE001 - the ledger could not be read
        return NotifyReport("did_not_run", f"cannot derive the alerts: {type(e).__name__}")
    by_name = {ch.name: ch for ch in cfg.global_.notify}
    at = now.isoformat(timespec="seconds")
    sent, failed = [], []
    for s in to_send:
        why, part = _attempt(ctx, by_name[s.channel], s, at)
        extra: dict = {}
        try:
            if part is not None:  # launch review r7: who got it is recorded, the window moves
                deliver.record(store, s, True, why, delivered=part.delivered, refused=part.refused)
                why = f"{why}; delivered to the others and recorded as sent"
                extra = {"refused": list(part.refused)}
            else:
                deliver.record(store, s, not why, why)
        except Exception as e:  # noqa: BLE001 - not recorded: due again next pass
            why = (f"{why}; " if why else "accepted but ") + f"not recorded ({type(e).__name__})"
        if why:
            failed.append(_id(s) | {"why": why} | extra)
        else:
            sent.append(_id(s) | {"title": s.title})
    dfr = tuple(_id(s) for s in deferred)
    if failed:
        reason = f"{len(failed)} of {len(to_send)} sends failed"
        return NotifyReport("failed", reason, tuple(sent), tuple(failed), dfr)
    reason = f"sent {len(sent)}, deferred {len(dfr)}" if sent or dfr else "nothing due"
    return NotifyReport("passed", reason, tuple(sent), (), dfr)


def send_once(ctx: NotifyCtx) -> NotifyReport:
    """One pass (decision 0063 r1-r6). Never raises."""
    try:
        cfg = _gate(ctx)
    except _NotRun as e:
        return NotifyReport("did_not_run", str(e))
    if not cfg.global_.notify:
        return NotifyReport("passed", NO_CHANNELS)
    try:
        with named_lock(ctx.state, NOTIFY_LOCK, timeout_s=LOCK_TIMEOUT_S):
            store = Store(ctx.state)
            try:
                return _pass(ctx, store, cfg)
            finally:
                store.close()
    except LockTimeout:
        return NotifyReport("did_not_run", "notify lock busy: another notify pass is running")
    except Exception as e:  # noqa: BLE001 - lock dir or DB unusable: did_not_run
        return NotifyReport("did_not_run", f"{type(e).__name__}: {e}")


def notify_test(ctx: NotifyCtx, name: str) -> tuple[int, dict | str]:
    """One test message on channel `name` (decision 0063 r7): 0 accepted, 1 not, 2 not run."""
    try:
        cfg = _gate(ctx)
    except _NotRun as e:
        return 2, str(e)
    ch = next((c for c in cfg.global_.notify if c.name == name), None)
    if ch is None:
        return 2, f"no channel named {name!r} in the live config"
    at = ctx.now().isoformat(timespec="seconds")
    body = f"a test message from `autohotfix notify test` at {at}; nothing needs doing"
    send = deliver.Send(name, "test", "test", "autohotfix: test message", body, at, "low")
    why = _deliver(ctx, ch, send, at)
    out = {"channel": name, "accepted": not why, "why": why}
    try:
        store = Store(ctx.state)
        try:
            store.ledger_append(TEST_KIND, None, out)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - the message may have gone out: failed, not 2
        return 1, f"test sent (accepted: {not why}) but not recorded: {type(e).__name__}"
    return (0 if not why else 1), out


def status(ctx: NotifyCtx) -> tuple[int, dict | str]:
    """Open alerts with `since`, and per channel the last accepted send per key (0063 r8)."""
    if bad := _check.check_state(Path(ctx.state), Path(ctx.config_dir), read_only=True):
        return 2, bad
    try:
        cfg = load_live(ctx.config_dir)[1]
        store = open_read_only(ctx.state)
    except StateTooOld as e:
        return 2, str(e)
    except sqlite3.Error as e:
        return 2, f"cannot read state DB {ctx.state}: {type(e).__name__}: {e}"
    except Exception as e:  # noqa: BLE001 - ConfigError or an unreadable dir
        return 2, f"config: {type(e).__name__}: {e}"
    try:
        open_ = alerts.open_alerts(store, cfg, ctx.now())
        last = deliver._last_sent(store)
    except deliver.SentUnreadable as e:
        return 2, str(e)
    except Exception as e:  # noqa: BLE001
        return 2, f"cannot read the alerts: {type(e).__name__}"
    finally:
        store.close()
    channels: dict[str, list[dict]] = {ch.name: [] for ch in cfg.global_.notify}
    for (name, key), row in sorted(last.items()):
        if name in channels:
            p = row.payload
            entry = {"key": key, "event": p.get("event"), "title": p.get("title"), "at": row.at}
            if p.get("refused"):  # a partial delivery (launch review r7)
                entry["refused"] = p.get("refused")
            channels[name].append(entry)
    keep = ("key", "title", "since", "priority")
    return 0, {
        "open": [{k: getattr(a, k) for k in keep} for a in open_.values()],
        "channels": channels,
    }
