# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Hosts pages. `/hosts` is the overview of decision 0079 r6 (amending 0068 r3): one row
per configured host (id, never the address) with its status dot, kind, the newest run's row
counts, load, CPU and RAM bars, uptime, kernel and badges; nothing on it is an action. `/hosts/<id>`
has the host's state, windows and did_not_run whys, its rows, its pause and hold forms, open
proposals with their approve/reject form, and its sign-off (0070 r1, r3, r7); then its onboarding
forms (launch review B8, `page_host_forms`): units, reboot, the watch toggle and the snapshots it
can be reverted to."""

from __future__ import annotations

import sqlite3
from datetime import datetime

from autohotfix import _commands
from autohotfix.board import html, page_host_forms, page_proposals
from autohotfix.board._guard import read
from autohotfix.board._shape import check_last_run, check_rows
from autohotfix.board.html import esc
from autohotfix.board.page_home import _cmd, rows_table
from autohotfix.engine._run_stale import STALE
from autohotfix.state import hoststat
from autohotfix.state.hoststat import HostSnap, UnitSnap
from autohotfix.views import explain, pages, workers
from autohotfix.views.explain import last_run

DASH = "–"
_KIND = {"vm": "VM", "lxc": "LXC", "host": "host"}
# Not-sampled reasons shown as they are (0079 r4); any other why is "sample failed: <why>" (R17).
UNREADABLE = "host status unreadable"
_PLAIN = frozenset({"unreachable", "paused", "held", "never sampled", UNREADABLE})
_DOT_WORD = {"red": "problem", "amber": "attention", "grey": "not sampled", "green": "ok"}


def _wins(spans: list[list[str]]) -> str:
    return ", ".join(f"{a}-{b}" for a, b in spans) or "none"


def _state(h: dict) -> str:
    return "approved" if h["approved"] else ("watch" if h["watch"] else "not approved")


def _state_row(h: dict) -> list[object]:
    """The host page's state line: what 0068 r3 showed on /hosts and 0079 r6 moved here."""
    w = h["windows"]
    hold = h["hold"]
    held = "" if hold is None else html.Free(hold["reason"])  # free text; since is not
    since = "" if hold is None else hold["since"]
    return [_state(h), h["paused_until"] or "", held, since,
            f"deploy {_wins(w['deploy'])}; reboot {_wins(w['reboot'])}; {w['tz']}",
            html.Free("; ".join(h["did_not_run"]))]  # fmt: skip


_STATE_HEAD = ["state", "paused until", "hold", "held since", "windows", "did not run"]


def _not_sampled_text(reason: str) -> str:
    if reason in _PLAIN or reason.startswith("stale"):
        return f"not sampled: {reason}"
    return f"not sampled: sample failed: {reason}"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def _dot_reason(colour: str, sampled_why: str, units: list[UnitSnap], mine: list[dict],
                snap: HostSnap | None, now: datetime) -> str:  # fmt: skip
    """The reason of the dot `workers.host_dot` chose, in its order (0079 r6)."""
    statuses = sorted({r["status"] for r in mine})
    if colour == "grey":
        return _not_sampled_text(sampled_why)
    states = [workers.judge(u, now) for u in units]
    if colour == "red":
        red = [s for s in statuses if s in workers._RED_ROWS]
        if red:
            return ", ".join(red) + " in the newest run"
        return _plural(states.count("failed"), "failed worker")
    if colour == "amber":
        why = []
        if (n := states.count("warning")) > 0:
            why.append(_plural(n, "warning worker"))
        why += [s for s in statuses if s in workers._AMBER_ROWS]
        if snap is not None and snap.reboot_required:
            why.append("reboot needed")
        return ", ".join(why)
    return "ok"


def _dot(colour: str, reason: str, h: dict) -> str:
    text = f"{_DOT_WORD[colour]}: {reason}" if colour not in ("grey", "green") else reason
    if h["paused_until"]:
        text += f"; paused until {h['paused_until']}"
    if h["hold"] is not None:
        text += "; held"
    label = html.free(text)
    return f'<span class="dot dot-{colour}" title="{label}"><span class="vh">{label}</span></span>'


def _bar(pct: float | None) -> str:
    if pct is None:
        return DASH
    n = round(pct)
    return (
        f'<meter class="lvl-{workers.level(pct)}" min="0" max="100" value="{n}"></meter>'
        f'<span class="pct">{n}%</span>'
    )


def _ram(s: HostSnap) -> str:
    if s.ram_pct is None or s.ram_used is None or s.ram_total is None:
        return DASH
    used, total = s.ram_used, s.ram_total
    if total >= 1024**3:
        amount = f"{used / 1024**3:.1f}/{total / 1024**3:.1f} GiB"
    else:
        amount = f"{used / 1024**2:.0f}/{total / 1024**2:.0f} MiB"
    return f'{_bar(s.ram_pct)} <span class="amount">{esc(amount)}</span>'


def _badge(text: str, kind: str = "") -> str:
    cls = f"badge {kind}".strip()
    return f'<span class="{cls}">{esc(text)}</span>'


def _badges(h: dict, sampled: bool, snap: HostSnap | None, stale: int) -> str:
    out = []
    if h["approved"]:
        out.append(_badge("approved", "b-ok"))
    elif h["watch"]:
        out.append(_badge("watch", "b-info"))
    else:
        out.append(_badge("not approved", "b-muted"))
    if h["paused_until"]:
        out.append(_badge(f"paused until {h['paused_until']}", "b-warn"))
    if h["hold"] is not None:
        out.append(_badge("held", "b-warn"))
    if sampled and snap is not None and snap.reboot_required:
        out.append(_badge("reboot needed", "b-warn"))
    if stale:
        out.append(_badge(f"stale libraries: {stale}", "b-warn"))
    return " ".join(out)


def _num(n: int) -> str:
    return f'<td class="num">{n if n else DASH}</td>'


def _metric(text: str, cls: str = "num") -> str:
    return f'<td class="{cls}">{text}</td>'


def _overview_row(h: dict, snap: HostSnap | None, units: list[UnitSnap], rows: list[dict],
                  now: datetime, unreadable: bool) -> str:  # fmt: skip
    hid = h["id"]
    mine = [r for r in rows if r["host"] == hid]
    if unreadable:
        sampled, why = False, UNREADABLE
    else:
        sampled, why = workers.host_sampled(snap, now)
    colour = workers.host_dot(hid, None if unreadable else snap, units, mine, now)
    reason = _dot_reason(colour, why, units, mine, snap, now)
    if not sampled and colour == "red":  # a red row beats grey; the row still says why
        reason = f"{reason}; {_not_sampled_text(why)}"
    host = f'{_dot(colour, reason, h)} <a href="/hosts/{html.attr(hid)}">{esc(hid)}</a>'
    if not sampled:
        host += (
            f'<br><span class="why" aria-hidden="true">{html.free(_not_sampled_text(why))}</span>'
        )
    kind = _KIND.get(snap.virt or "") if snap is not None and snap.virt else None
    cells = [f'<td class="host">{host}</td>',
             f"<td>{_badge(kind, 'b-kind') if kind else DASH}</td>"]  # fmt: skip
    counts = dict.fromkeys(workers.COLUMNS, 0)
    for r in mine:
        counts[workers.column_of(r["status"])] += 1
    cells += [_num(counts[c]) for c in workers.COLUMNS]
    cells.append(_num(len(mine)))
    if sampled and snap is not None:
        load = DASH if snap.load_per_core is None else f"{snap.load_per_core:.2f}"
        up = DASH if snap.uptime_s is None else workers._compact(snap.uptime_s)
        kernel = esc(snap.kernel) if snap.kernel else DASH
        if snap.distro:
            kernel += f" {_badge(snap.distro, 'b-distro')}"
        cells += [_metric(load), _metric(_bar(snap.cpu_pct), "bar"),
                  _metric(_ram(snap), "bar"), _metric(esc(up)), _metric(kernel, "kernel")]  # fmt: skip
    else:
        cells += [_metric(DASH) for _ in range(5)]
    stale = sum(1 for r in mine if r.get("tree") == STALE)
    cells.append(f'<td class="badges">{_badges(h, sampled, snap, stale)}</td>')
    return "<tr>" + "".join(cells) + "</tr>"


_HEAD = ("host", "kind", *workers.COLUMNS, "total", "load/cores", "CPU", "RAM", "uptime",
         "kernel", "badges")  # fmt: skip


def _latest(store, ids: set[str]):
    """Host status of the configured hosts only (R15). An unreadable store is None: every host
    then reads as not sampled, and the rest of the page still shows (0079 r4)."""
    try:
        snaps, units = hoststat.latest(store)
    except (sqlite3.Error, ValueError, TypeError, KeyError):
        return None
    return ({k: v for k, v in snaps.items() if k in ids},
            {k: v for k, v in units.items() if k in ids})  # fmt: skip


def overview(got: list[dict], latest, rows: list[dict], now: datetime) -> str:
    nums = {*workers.COLUMNS, "total"}
    head = "".join(
        f'<th scope="col" class="num">{esc(c)}</th>'
        if c in nums
        else f'<th scope="col">{esc(c)}</th>'
        for c in _HEAD
    )
    snaps, units = latest if latest is not None else ({}, {})
    body = "".join(
        _overview_row(h, snaps.get(h["id"]), units.get(h["id"], []), rows, now, latest is None)
        for h in got
    )
    return (
        f'<div class="table-wrap"><table class="hosts"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def _controls(host: str, h: dict, ledger: bool, csrf: str, back: str) -> str:
    """The pause form (or the release form of a ledger pause) and the hold release (0069 r1)."""
    out = []
    if ledger:
        out.append(_cmd(_commands.pause_release(host)))
        out.append(html.action_form("pause_release", {"host": host}, "Release pause", csrf, back))
    else:
        out.append(_cmd(_commands.pause_set(host)))
        out.append(html.action_form("pause_set", {"host": host}, "Pause", csrf, back, True))
    if h["hold"] is not None:
        out.append(_cmd(_commands.hold_release(host)))
        out.append(html.action_form("hold_release", {"host": host}, "Release hold", csrf, back))
    return f"<div><strong>{esc(host)}</strong> {''.join(out)}</div>"


def _sign_off(host: str, csrf: str, back: str) -> str:
    """Sign-off (0070 r7): adds the `person` proposal `hosts[<id>].approved = true`; it never
    approves. The second click is Approve on the proposals page."""
    form = html.action_form("sign_off", {"host": host}, "Sign off (adds a proposal)", csrf, back)
    return f"<h2>Sign off</h2>{form}"


def _forms(ctx, store, cfg, host_id: str, csrf: str, back: str) -> str:
    """The onboarding forms of launch review B8 (`page_host_forms`)."""
    h = next(h for h in cfg.hosts if h.id == host_id)
    can_run = getattr(ctx, "importer", None) is not None  # the Reboot / Revert buttons
    snaps = read(lambda: page_host_forms.revertable(store, cfg, h))
    return (
        page_host_forms.units(h, csrf, back)
        + page_host_forms.reboot(h, csrf, back, can_run)
        + page_host_forms.watch(h, csrf, back)
        + page_host_forms.snapshots(h, snaps, csrf, back, can_run)
    )


def _ledger_hosts(cfg, store, now) -> set[str]:
    return {p["host"] for p in explain.pause_list(cfg, store, now, None) if p["source"] == "ledger"}


def _load_list(cfg, store, now) -> tuple[list[dict], set[str]]:
    """The host rows, after the same shape checks as Home (0068 r6): the newest summary's
    rows (status, vulns, when) and its outcome and reason."""
    check_rows(pages.last_rows(store))
    run = last_run(store)
    check_last_run(None if run is None else {k: run.get(k) for k in ("outcome", "reason")})
    return pages.hosts(cfg, store, now), _ledger_hosts(cfg, store, now)


def _load_overview(cfg, store, now):
    got, _ = _load_list(cfg, store, now)
    return got, _latest(store, {h.id for h in cfg.hosts}), pages.last_rows(store)


def render_list(ctx, store, cfg, params) -> tuple[int, str]:
    now = ctx.clock()
    got, latest, rows = read(lambda: _load_overview(cfg, store, now))
    body = overview(got, latest, rows, now)
    return 200, html.page("Hosts", body, params["csrf"], params.get("message"))


def _checked(cfg, store, now, host) -> list[dict]:
    rows = pages.host_rows(cfg, store, now, host)
    check_rows(rows)
    return rows


def render_one(ctx, store, cfg, params) -> tuple[int, str]:
    host = params["id"]
    try:
        rows = read(lambda: _checked(cfg, store, ctx.clock(), host))
    except KeyError:
        return 404, html.page(
            "Not found", "<p>No such host.</p>", params["csrf"], params.get("message")
        )
    got, ledger = read(lambda: _load_list(cfg, store, ctx.clock()))
    this = next(h for h in got if h["id"] == host)
    body = html.table(_STATE_HEAD, [_state_row(this)])  # 0079 r6: moved here from /hosts
    body += f"<h2>Rows of the newest run</h2>{rows_table(rows)}"
    body += _controls(host, this, host in ledger, params["csrf"], f"/hosts/{host}")
    props = [p for p in params["proposals"] if p.host_id == host]
    body += f"<h2>Open proposals</h2>{page_proposals.table(props, cfg.version)}"  # 0070 r1
    back = f"/hosts/{host}"
    body += page_proposals.form(props, cfg.version, params["csrf"], back)  # 0070 r3
    if not this["approved"] and all(p.path != f"hosts[{host}].approved" for p in props):
        body += _sign_off(host, params["csrf"], back)  # 0070 r7
    body += _forms(ctx, store, cfg, host, params["csrf"], back)
    return 200, html.page(f"Host {host}", body, params["csrf"], params.get("message"))
