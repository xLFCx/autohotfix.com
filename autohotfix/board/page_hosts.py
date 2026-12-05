# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Hosts pages (decision 0068 r3): one row per host (id, never the address) and one
host's rows, open proposals with their approve/reject form, and its sign-off (0070 r1, r3, r7);
then its onboarding forms (launch review B8, `page_host_forms`): units, reboot, the watch toggle
and the snapshots it can be reverted to."""

from __future__ import annotations

from autohotfix import _commands
from autohotfix.board import html, page_host_forms, page_proposals
from autohotfix.board._guard import read
from autohotfix.board._shape import check_last_run, check_rows
from autohotfix.board.html import esc
from autohotfix.board.page_home import _cmd, rows_table
from autohotfix.views import explain, pages
from autohotfix.views.explain import last_run


def _wins(spans: list[list[str]]) -> str:
    return ", ".join(f"{a}-{b}" for a, b in spans) or "none"


def _state(h: dict) -> str:
    return "approved" if h["approved"] else ("watch" if h["watch"] else "not approved")


def _row(h: dict) -> list[object]:
    w = h["windows"]
    hold = h["hold"]
    held = "" if hold is None else html.Free(hold["reason"])  # free text; since is not
    since = "" if hold is None else hold["since"]
    counts = ", ".join(f"{k} {v}" for k, v in sorted(h["counts"].items())) or "none"
    return [h["id"], _state(h), h["paused_until"] or "", held, since,
            f"deploy {_wins(w['deploy'])}; reboot {_wins(w['reboot'])}; {w['tz']}",
            counts, html.Free("; ".join(h["did_not_run"]))]  # fmt: skip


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


def render_list(ctx, store, cfg, params) -> tuple[int, str]:
    got, ledger = read(lambda: _load_list(cfg, store, ctx.clock()))
    head = [
        "host",
        "state",
        "paused until",
        "hold",
        "held since",
        "windows",
        "newest run rows",
        "did not run",
    ]
    cells = [_row(h) for h in got]
    links = "".join(f'<li><a href="/hosts/{esc(h["id"])}">{esc(h["id"])}</a></li>' for h in got)
    forms = "".join(_controls(h["id"], h, h["id"] in ledger, params["csrf"], "/hosts") for h in got)
    body = html.table(head, cells) + f"<ul>{links}</ul>" + forms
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
    body = f"<h2>Rows of the newest run</h2>{rows_table(rows)}"
    got, ledger = read(lambda: _load_list(cfg, store, ctx.clock()))
    this = next(h for h in got if h["id"] == host)
    body += _controls(host, this, host in ledger, params["csrf"], f"/hosts/{host}")
    props = [p for p in params["proposals"] if p.host_id == host]
    body += f"<h2>Open proposals</h2>{page_proposals.table(props, cfg.version)}"  # 0070 r1
    back = f"/hosts/{host}"
    body += page_proposals.form(props, cfg.version, params["csrf"], back)  # 0070 r3
    if not this["approved"] and all(p.path != f"hosts[{host}].approved" for p in props):
        body += _sign_off(host, params["csrf"], back)  # 0070 r7
    body += _forms(ctx, store, cfg, host, params["csrf"], back)
    return 200, html.page(f"Host {host}", body, params["csrf"], params.get("message"))
