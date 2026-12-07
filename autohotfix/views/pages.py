# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Page data of the read-only board (decisions 0045, 0068): pure functions of the live config
and the state DB, shared with `autohotfix explain`. Nothing here writes or opens the network.

Every function raises on a source it cannot read (`ControlUnreadable`, `ValueError`,
`TypeError`, `KeyError` for an id that is not there): the caller says "cannot tell" (decision
0021), none returns an empty result for something it could not read. A host's `addr` is
never part of any result.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta
from typing import get_args
from urllib.parse import urlsplit

from autohotfix import SOURCE_URL, __version__
from autohotfix.config.model import Config, Email, Host
from autohotfix.engine._run_watch import under_watch
from autohotfix.engine.schedule import Status
from autohotfix.notify.alerts import open_alerts
from autohotfix.registry.npm import NPM_BASE
from autohotfix.registry.pypi import PYPI_BASE
from autohotfix.state.store import Store
from autohotfix.views.explain import SUMMARY, explain_data, last_run, summary_rows

NEEDS_YOU = ("needs_you", "needs_human", "major", "refused")
DID_NOT_RUN = ("did_not_run", "lock_busy")
AUTOMATIC = ("wait", "apply_in_window", "queued", "outside_window", "watch", "apt_watch")
HELD_UPSTREAM = ("held_upstream",)  # waits on upstream, not on a person (decision 0081)
STATUSES = frozenset(get_args(Status))  # every status a summary row can carry (the engine's set)
_OUTCOMES = ("passed", "failed", "did_not_run")
_APPLIED_SKIP = "change_started"  # the start marker, not a result


def _aware(raw: object, what: str) -> datetime:
    if not isinstance(raw, str):
        raise TypeError(f"{what} is not a string")
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"{what} has no timezone")
    return dt


def applied(store: Store, now: datetime, hours: int = 24) -> list[dict]:
    """`change_*` result rows of the last `hours`, newest first (decision 0068 rule 2). A
    row whose `at` does not parse raises: it cannot be placed in time, so it is not skipped.
    A result row not shaped as the engine writes it raises too: a payload that is not a mapping,
    an outcome outside the three, `all_checks_ran` not a bool, a `tag` that is neither a
    non-empty string nor absent (a refusal before any change had a tag records none)."""
    floor = now - timedelta(hours=hours)
    found = []
    for r in store.ledger(not_kinds=(SUMMARY,)):  # change_* rows; never every summary (B6)
        if not r.kind.startswith("change_") or r.kind == _APPLIED_SKIP:
            continue
        at = _aware(r.at, f"ledger row {r.id} at")
        if at >= floor:
            found.append((at, r.id, r))
    found.sort(key=lambda t: (t[0], t[1]), reverse=True)
    return [_applied_row(r) for _, _, r in found]


def _applied_row(r) -> dict:
    p = r.payload
    if not isinstance(p, dict):
        raise TypeError(f"ledger row {r.id} payload is not a mapping")
    tag, outcome, checks = p.get("tag"), p.get("outcome"), p.get("all_checks_ran")
    if tag is not None and not (isinstance(tag, str) and tag):
        raise TypeError(f"ledger row {r.id} has a tag that is not a non-empty string")
    if outcome not in _OUTCOMES:
        raise ValueError(f"ledger row {r.id} outcome is not passed, failed or did_not_run")
    if not isinstance(checks, bool):
        raise TypeError(f"ledger row {r.id} has no all_checks_ran")
    return {"at": r.at, "host": r.host_id, "kind": r.kind, "tag": tag, "outcome": outcome,
            "all_checks_ran": checks}  # fmt: skip


def home(cfg: Config, store: Store, now: datetime) -> dict:
    """The Home page (decision 0068 rule 2): rows by status (needs you, did not run,
    automatic, held upstream (0081 r3)), applied, held, alerts.
    `alerts` is `open_alerts` (the open set the notifier sends from; covered keys unused)."""
    data = explain_data(cfg, store, now)
    rows = data["rows"]
    if bad := next((r["status"] for r in rows if r["status"] not in STATUSES), None):
        raise ValueError(f"a summary row has a status the engine does not write: {bad!r}")
    return {
        "needs_you": [r for r in rows if r["status"] in NEEDS_YOU],
        "did_not_run": [r for r in rows if r["status"] in DID_NOT_RUN],
        "automatic": [r for r in rows if r["status"] in AUTOMATIC],
        "held_upstream": [r for r in rows if r["status"] in HELD_UPSTREAM],  # 0081 r3
        "applied": applied(store, now),
        "held": {k: data[k] for k in ("kill_switch", "breaker", "holds", "pauses")},
        "alerts": [asdict(a) for a in open_alerts(store, cfg, now).values()],
        "needs_human": data["needs_human"],
        "last_run": data["last_run"],
    }


def _windows(h: Host) -> dict:
    w = h.windows
    return {"deploy": [list(x) for x in w.deploy], "reboot": [list(x) for x in w.reboot],
            "tz": w.tz}  # fmt: skip


def _paused_until(pauses: list[dict], host: str) -> str | None:
    mine = [p["until"] for p in pauses if p["host"] == host]
    return max(mine, key=lambda u: _aware(u, "pause until"), default=None)


def hosts(cfg: Config, store: Store, now: datetime, rows: list[dict] | None = None) -> list[dict]:
    """One row per configured host, sorted by id (decision 0068 rule 3): no address. `rows`
    are the newest run's rows when the caller already read them (one read per page)."""
    data = explain_data(cfg, store, now)
    held = {h["host"]: h for h in data["holds"]}
    if rows is None:
        rows = last_rows(store)
    out = []
    for h in sorted(cfg.hosts, key=lambda x: x.id):
        mine = [r for r in rows if r["host"] == h.id]
        counts: dict[str, int] = {}
        for r in mine:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        out.append(
            {"id": h.id, "approved": h.approved, "watch": under_watch(h),
             "paused_until": _paused_until(data["pauses"], h.id), "hold": held.get(h.id),
             "windows": _windows(h), "counts": counts,
             "did_not_run": [r["why"] for r in mine if r["status"] == "did_not_run"]}
        )  # fmt: skip
    return out


def last_rows(store: Store) -> list[dict]:
    run = last_run(store)
    return [] if run is None else summary_rows(run)


def host_rows(cfg: Config, store: Store, now: datetime, host_id: str) -> list[dict]:
    """`/hosts/<id>`: that host's rows of the newest summary. An id not in the config is a
    KeyError, not an empty list."""
    if host_id not in {h.id for h in cfg.hosts}:
        raise KeyError(host_id)
    return explain_data(cfg, store, now, host=host_id)["rows"]


def _run_fields(r) -> dict:
    p = r.payload
    for k in ("outcome", "reason"):
        if not isinstance(p.get(k), str):
            raise TypeError(f"run_summary row {r.id} has no {k}")
    return {"id": r.id, "at": r.at, "outcome": p["outcome"], "reason": p["reason"]}


def runs(store: Store, limit: int = 50) -> list[dict]:
    """The `limit` newest `run_summary` rows, newest first (decision 0068 rule 4)."""
    return [_run_fields(r) for r in store.ledger_newest(SUMMARY, limit)] if limit > 0 else []


def run(store: Store, ledger_id: int) -> dict:
    """`/runs/<id>`: one summary's rows and changes. KeyError for an id that is not a
    `run_summary`."""
    r = store.ledger_row(ledger_id)
    if r is None or r.kind != SUMMARY:  # never recorded, or pruned (launch review B6)
        raise KeyError(ledger_id)
    return run_from_row(r)


def run_from_row(r) -> dict:
    """`run` of a `run_summary` row already read (one read: a prune between two reads of the
    same id must not turn a page into "cannot tell", p27 G5 F)."""
    changes = r.payload.get("changes")
    if changes is None:  # only a missing key or null means "no changes"
        changes = []
    if not isinstance(changes, list):
        raise TypeError(f"run_summary row {r.id} 'changes' is not a list")
    return _run_fields(r) | {"rows": summary_rows(r.payload), "changes": changes}


def _origin(url: str) -> str:
    sp = urlsplit(url)
    if not sp.hostname:
        raise ValueError("a configured URL has no host name")
    return (
        f"{sp.scheme}://{sp.hostname}{sp.path}"
        if sp.path not in ("", "/")
        else (f"{sp.scheme}://{sp.hostname}/")
    )


def about(cfg: Config | None) -> dict:
    """Version, source link and the outbound destinations in use (decision 0068 rule 5): the
    two registries, OSV while CVE is enabled, and each notify channel's HOST NAME only (never
    its path, topic, user or secret). With no config version (None, decision 0073 r11): the
    two registries only."""
    dests = [PYPI_BASE, NPM_BASE]
    if cfg is None:
        return {"version": __version__, "source_url": SOURCE_URL, "destinations": dests}
    if cfg.global_.cve.enabled:
        dests.append(_origin(cfg.global_.cve.osv_url))
    for ch in cfg.global_.notify:
        host = ch.smtp_host if isinstance(ch, Email) else urlsplit(ch.url).hostname
        if not host:
            raise ValueError(f"notify channel {ch.name} has no host name")
        dests.append(host)
    return {"version": __version__, "source_url": SOURCE_URL, "destinations": dests}
