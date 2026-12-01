# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The "Choose a safety net" table and form on /setup (decision 0075 r3, r5): rendering only;
`POST /act/safety_net` is the action (r4), and the proposal it writes is approved on Proposals.

The rows come from `views.setup` (`safety_choices`): hosts with no `hypervisor` block, no open
proposal for one, and a well-formed `choice` in their latest inventory document. GET makes no
live call, so the figures are as fresh as the last inventory run; the engine re-checks free
space before each backup.

Masked view: the rows are listed (names through the text rules) with no form, because the form
must post the raw host id and storage name, which may embed an address. Nothing is preselected.
The form also posts `at`, the time of the inventory document shown, so the action refuses a pick
made from a page older than the latest document (r4 as amended 2026-12-01).
"""

from __future__ import annotations

from collections.abc import Sequence

from autohotfix.board import html
from autohotfix.board.html import attr, esc
from autohotfix.hypervisor.plan import human

LOW = " (not enough free space now)"


def ids(rows: Sequence[dict]) -> list[str]:
    """Every host id, cluster, node and storage name the table renders (mask labels)."""
    out: list[str] = []
    for r in rows:
        out += [r["host"], r["guest"]["cluster"], r["guest"]["node"]]
        out += [t["storage"] for t in r["targets"]]
    return out


def texts(rows: Sequence[dict]) -> list[str]:
    """Every free text the table renders (mask labels)."""
    out: list[str] = []
    for r in rows:
        out += [r["name"], r["why"]] + [t["why"] for t in r["targets"] if t["why"]]
    return [t for t in out if t]


def _where(r: dict, v) -> str:
    g = r["guest"]
    return f"vmid {g['vmid']} on {v.ident(g['cluster'])}/{v.ident(g['node'])}"


def _radio(t: dict, v) -> str:
    """One target. A target that is not usable is `disabled` with its why, so a storage named
    `none` never reaches the form as `value="none"` (0075 r2 as amended 2026-12-01)."""
    label = (
        f"{esc(v.ident(t['storage']))} — {esc(human(t['free']))} free, "
        f"{esc(human(t['need'], up=True))} needed"
    )
    val = attr(t["storage"])
    if not t["usable"]:  # no value at all: a disabled radio never carries a storage name
        return (
            f'<label><input type="radio" name="choice" disabled> '
            f"{label}: {esc(v.text(t['why']))}</label><br>"
        )
    low = LOW if t["free"] < t["need"] else ""
    return (
        f'<label><input type="radio" name="choice" value="{val}" required> {label}{low}</label><br>'
    )


def _form(r: dict, v, csrf: str) -> str:
    hidden = "".join(
        f'<input type="hidden" name="{k}" value="{attr(val)}">'
        for k, val in (("csrf", csrf), ("back", "/setup"), ("host", r["host"]), ("at", r["at"]))
    )
    radios = "".join(_radio(t, v) for t in r["targets"])
    none = (
        '<label><input type="radio" name="choice" value="none" required> '
        "none (no safety net)</label><br>"
    )
    return (
        f'<form class="act" method="post" action="/act/safety_net">{hidden}{radios}{none}'
        f'<p>{html.WHO_INPUTS}</p><button type="submit">Propose</button></form>'
    )


def table(d: dict, v, *, csrf: str) -> str:
    """The sub-table, or "" when no host has a choice (the page is then unchanged)."""
    rows = d["safety_choices"]
    if not rows:
        return ""
    out = "<h3>Choose a safety net</h3>"
    if v.names is not None:
        cells = [
            [v.ident(r["host"]), v.text(r["name"]), _where(r, v), v.text(r["why"]), r["at"]]
            for r in rows
        ]
        heads = ["host", "guest", "where", "why", "inventory"]
        return out + html.table(heads, cells) + "<p>unmask to choose</p>"
    for r in rows:
        out += (
            f"<p>{esc(v.ident(r['host']))}: guest {esc(v.text(r['name']))}, "
            f"{esc(_where(r, v))}; {esc(v.text(r['why']))}; inventory of {esc(r['at'])}</p>"
            + _form(r, v, csrf)
        )
    return out
