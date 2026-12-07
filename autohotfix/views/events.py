# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Activity's event lines: one line per ledger row (decision 0081 r1).

Every kind the package writes has its own words here (a test walks the source for the writers);
a kind with none is shown as the bare kind, never dropped. A line shows the row's host and a fixed
set of plain fields (never an address, never a nested value), each cut to `VALUE_MAX`. The page
redacts the text like every other free text (0068 r7). A `run_summary` reads `run <id>:
<outcome>` and links `/runs/<id>`; a row naming a host links `/hosts/<id>`.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from autohotfix._ids import HOST_ID_RE
from autohotfix.state.store import RUN_SUMMARY, LedgerRow

__all__ = ["SOURCE", "Line", "event_line", "known"]

SOURCE = "events"
VALUE_MAX = 120
# The fields shown, in this order, when they are a plain string, number or boolean.
FIELDS = ("tree", "package", "name", "lane", "tag", "kind", "outcome", "channel", "event",
          "title", "step", "by", "reason", "until", "why")  # fmt: skip

WORDS = {
    "apt_index_refresh": "apt index refresh",
    "apt_mode": "apt mode",
    "apt_outcome": "apt outcome",
    "bad_release_release": "bad release released",
    "bad_release_set": "bad release held everywhere",
    "board_discover": "discovery from the board",
    "board_inventory": "inventory from the board",
    "board_observe_propose": "observation proposal from the board",
    "board_observe_start": "observation started from the board",
    "breaker_resume": "breaker resumed",
    "breaker_tripped": "breaker tripped",
    "change_started": "change started",
    "config_approved": "config approved",
    "config_bootstrap": "config created",
    "config_corrupt": "config corrupt",
    "config_rollback": "config rolled back",
    "discover_run": "discovery",
    "host_hold": "host hold",
    "host_hold_release": "host hold released",
    "host_import_failed": "host import failed",
    "host_imported": "host imported",
    "host_key_forgotten": "host key forgotten",
    "host_pause": "host paused",
    "host_pause_release": "host pause released",
    "host_rekey_failed": "host re-key failed",
    "host_rekeyed": "host re-keyed",
    "hypervisor_add_failed": "hypervisor add failed",
    "hypervisor_added": "hypervisor added",
    "inventory_run": "inventory",
    "kill_switch_clear": "kill switch cleared",
    "kill_switch_set": "kill switch set",
    "needs_human_ack": "needs-human result acknowledged",
    "notify_channel_set": "alert channel set",
    "notify_failed": "alert not delivered",
    "notify_sent": "alert sent",
    "notify_test": "test alert",
    "observe_failed": "observation sample failed",
    "observe_propose": "observation proposal",
    "observe_recovered": "observation sample recovered",
    "pkg_hold_expired": "package hold expired",
    "pkg_hold_release": "package hold released",
    "pkg_hold_set": "package hold set",
    "proposals_rejected": "proposals rejected",
    "safety_net": "safety net taken",
    "safety_net_intent": "safety net about to be taken",
    "safety_net_lost": "safety net lost",
    "safety_net_pruned": "safety net pruned",
    "snapshot_revert": "snapshot revert",
    "state_init": "state created",
    "state_paired": "state paired with the config",
}
# kind families: change_<lane> (a lane's change row) and lane_<lane>_plan (its plan evidence)
_CHANGE, _PLAN = ("change_", ""), ("lane_", "_plan")


@dataclass(frozen=True)
class Line:
    at: str
    source: str
    text: str
    link: str | None


def _family(kind: str) -> str | None:
    for (pre, post), word in ((_CHANGE, "change"), (_PLAN, "plan")):
        if kind.startswith(pre) and kind.endswith(post) and len(kind) > len(pre) + len(post):
            return f"{word} {kind[len(pre) : len(kind) - len(post)]}"
    return None


def _words(kind: str) -> str | None:
    if kind == RUN_SUMMARY:
        return "run"
    return WORDS.get(kind) or _family(kind)


def known(kind: str) -> bool:
    """The kind has its own words (not the bare-kind fallback)."""
    return _words(kind) is not None


def _value(v: object) -> str | None:
    if isinstance(v, bool | int | float) or (isinstance(v, str) and v.strip()):
        s = " ".join(str(v).split())
        return s if len(s) <= VALUE_MAX else s[: VALUE_MAX - 3] + "..."
    return None


def _host(row: LedgerRow) -> str | None:
    h = row.host_id if row.host_id is not None else row.payload.get("host")
    return h if isinstance(h, str) and h else None


def _summary(row: LedgerRow) -> Line:
    p = row.payload
    outcome = _value(p.get("outcome")) or "no outcome recorded"
    text = f"run {row.id:d}: {outcome}"
    if (why := _value(p.get("reason"))) is not None:
        text += f": {why}"
    return Line(row.at, SOURCE, text, f"/runs/{row.id:d}")


def event_line(row: LedgerRow) -> Line | None:
    """The row as one line (never None today: an unknown kind is its bare kind). A payload that
    is not a mapping is read as `{}`: the row still shows under its kind's words."""
    if not isinstance(row.payload, dict):
        row = replace(row, payload={})
    if row.kind == RUN_SUMMARY:
        return _summary(row)
    words = _words(row.kind)
    if words is None:
        return Line(row.at, SOURCE, row.kind, None)
    host = _host(row)
    parts = [words] + ([_value(host) or ""] if host else [])
    fields = [f"{k} {v}" for k in FIELDS if (v := _value(row.payload.get(k))) is not None]
    text = " ".join(parts) + (": " + ", ".join(fields) if fields else "")
    link = f"/hosts/{host}" if host and HOST_ID_RE.fullmatch(host) else None
    return Line(row.at, SOURCE, text, link)
