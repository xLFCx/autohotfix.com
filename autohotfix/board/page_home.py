# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Home page (decision 0068 r2): the host-access banner (launch review B3), needs you, open
proposals (a count, 0070 r1), did not run, automatic, held upstream (0081 r3), applied, held,
open alerts. Needs you and Automatic rows carry a package hold form (0081 r4)."""

from __future__ import annotations

from autohotfix import _commands
from autohotfix.board import _hostaccess, html, page_held
from autohotfix.board._guard import read
from autohotfix.board._shape import check_last_run, check_rows
from autohotfix.board.html import esc
from autohotfix.lanes._common import TAG_RE
from autohotfix.views import pages

ROW_HEAD = ["host", "tree", "package", "status", "why", "when", "vulnerabilities"]


def row_cells(r: dict) -> list[object]:
    vulns = ", ".join(r["vulns"]) if r.get("vulns") else ""
    return [
        r["host"],
        r["tree"],
        r["name"],
        r["status"],
        html.Free(r["why"]),
        r.get("when") or "",
        vulns,
    ]


HOLD_HEAD = "package hold"


def _table(head: list[str], cells: list[list[object]], extra: list[str]) -> str:
    """`html.table` plus one trailing cell of trusted HTML per row (a form built with
    `html.action_form`)."""
    th = "".join(f"<th>{esc(h)}</th>" for h in head)
    body = "".join(
        "<tr>" + "".join(f"<td>{esc(c)}</td>" for c in row) + f"<td>{x}</td></tr>"
        for row, x in zip(cells, extra, strict=True)
    )
    return f"<table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


def rows_table(rows: list[dict], forms: page_held.Forms | None = None) -> str:
    """The rows; with `forms`, a package hold column (0081 r4)."""
    if not rows:
        return "<p>none</p>"
    if forms is None:
        return html.table(ROW_HEAD, [row_cells(r) for r in rows])
    return _table([*ROW_HEAD, HOLD_HEAD], [row_cells(r) for r in rows],
                  [forms.hold(r) for r in rows])  # fmt: skip


def close_with(r: dict) -> str:
    tag = (r.get("change") or {}).get("tag")
    if r["status"] == "needs_human" and isinstance(tag, str) and tag:
        return _commands.needs_human_ack(r["host"], tag)
    return f"see `{_commands.EXPLAIN} --host {r['host']}`"


def needs_you_table(rows: list[dict], forms: page_held.Forms | None = None) -> str:
    if not rows:
        return "<p>none</p>"
    cells = [[*row_cells(r), close_with(r)] for r in rows]
    if forms is None:
        return html.table([*ROW_HEAD, "close with"], cells)
    return _table([*ROW_HEAD, "close with", HOLD_HEAD], cells, [forms.hold(r) for r in rows])


def _cmd(text: str) -> str:
    return f"<code>{esc(text)}</code>"


def _cell(text: str, form: str) -> str:
    return f"<td>{_cmd(text)}{form}</td>"


def _plain(tag: object) -> bool:
    """Redaction leaves the tag as it is (0068 r7): else the form would post another tag."""
    return esc(tag) == html.attr(tag)


def _needs_human(items: list[dict], csrf: str, known: set[str]) -> str:
    if not items:
        return ""
    rows = "".join(
        f"<tr><td>{esc(n['host'])}</td><td>{esc(n['tag'])}</td><td>{html.free(n['outcome'])}</td>"
        f"<td>{esc(n['at'])}</td>"
        + _cell(
            _commands.needs_human_ack(n["host"], n["tag"]),
            html.action_form(
                "needs_human_ack", {"host": n["host"], "tag": n["tag"]}, "Ack", csrf, "/"
            )
            if n["host"] in known and TAG_RE.fullmatch(str(n["tag"])) and _plain(n["tag"])
            else "",
        )
        + "</tr>"
        for n in items
    )
    head = "".join(f"<th>{h}</th>" for h in ("host", "change", "outcome", "since", "close with"))
    return f"<h3>Open needs-human results</h3><table><tr>{head}</tr>{rows}</table>"


def _held_row(what: str, host: str, since: str, who: str, until: str, close: str) -> str:
    """One Held row; `who` (by and reason) is free text (0068 r7)."""
    cells = "".join(f"<td>{esc(c)}</td>" for c in (what, host, since, html.Free(who), until))
    return f"<tr>{cells}{close}</tr>"


def _held(held: dict, csrf: str, known: set[str]) -> str:
    out = []

    def form(name: str, label: str, fields: dict[str, str] | None = None) -> str:
        return html.action_form(name, fields or {}, label, csrf, "/")

    if (k := held["kill_switch"]) is not None:
        who = f"{k['by']}: {k['reason']}"
        close = _cell(_commands.kill_clear(), form("kill_clear", "Clear kill switch"))
        out.append(_held_row("kill switch", "", k["since"], who, "", close))
    if (b := held["breaker"]) is not None:
        close = _cell(_commands.breaker_resume(), form("breaker_resume", "Resume breaker"))
        out.append(_held_row("breaker", "", b["since"], b["reason"], "", close))
    for h in held["holds"]:
        f = form("hold_release", "Release hold", {"host": h["host"]})
        f = f if h["host"] in known else ""
        out.append(_held_row("hold", h["host"], h["since"], h["reason"], "",
                   _cell(_commands.hold_release(h["host"]), f)))  # fmt: skip
    for p in held["pauses"]:
        who = f"{p['by']}: {p['reason']}" if p["by"] else p["source"]
        f = form("pause_release", "Release pause", {"host": p["host"]})
        if p["source"] == "ledger":
            close = _cell("expires by itself", f if p["host"] in known else "")
        else:
            close = _cell("expires by itself; edit the config to lift it early", "")
        out.append(_held_row("pause", p["host"], "", who, p["until"], close))
    if out:
        head = "".join(
            f"<th>{h}</th>" for h in ("what", "host", "since", "who and why", "until", "close with")
        )
        body = f"<table><tr>{head}</tr>{''.join(out)}</table>"
    else:
        body = "<p>nothing held</p>"
    if held["kill_switch"] is None:
        body += f"<p>Stop all changes: {_cmd(_commands.kill_set())}</p>" + form(
            "kill_set", "Set kill switch"
        )
    return body


def _alerts(alerts: list[dict]) -> str:
    if not alerts:
        return "<p>none</p>"
    return html.table(
        ["alert", "since", "priority"],
        [[html.Free(a["title"]), a["since"], a["priority"]] for a in alerts],
    )


def _applied(rows: list[dict]) -> str:
    if not rows:
        return "<p>none</p>"
    head = ["at", "host", "kind", "tag", "outcome", "all checks ran"]
    return html.table(
        head,
        [
            [r["at"], r["host"], r["kind"], r["tag"] or "", r["outcome"], r["all_checks_ran"]]
            for r in rows
        ],
    )


ACTIVITY = ' (<a href="/activity">Activity</a>)'  # what the jobs are doing now (0081 r1)


def _last_run(last: dict | None) -> str:
    if last is None:
        return f"<p>no run recorded yet{ACTIVITY}</p>"
    shown = f"{esc(last['at'])}: {esc(last['outcome'])}: {html.free(last['reason'])}"
    cls = ' class="did-not-run"' if last["outcome"] == "did_not_run" else ""
    return f"<p{cls}>last run {shown}{ACTIVITY}</p>"  # only the reason is free text (0021)


def _load(cfg, store, now) -> dict:
    data = pages.home(cfg, store, now)
    check_rows(data["needs_you"] + data["did_not_run"] + data["automatic"] + data["held_upstream"])
    check_last_run(data["last_run"])
    return data | {"held_data": page_held.load(cfg, store, now)}


def render(ctx, store, cfg, params) -> tuple[int, str]:
    data = read(lambda: _load(cfg, store, ctx.clock()))
    known = {h.id for h in cfg.hosts}  # a host out of the config would only get a 400
    props = params["proposals"]  # the count only (0070 r1)
    forms = page_held.forms(data["held_data"], params["csrf"], "/")
    body = (
        _hostaccess.banner(ctx, store, cfg)  # launch review B3: hosts cut off by an address change
        + _last_run(data["last_run"])
        + "<h2>Needs you</h2>"
        + needs_you_table(data["needs_you"], forms)
        + _needs_human(data["needs_human"], params["csrf"], known)
        + f'<h2>Proposals</h2><p><a href="/proposals">{len(props)} open proposal(s)</a></p>'
        + "<h2>Did not run</h2>"
        + rows_table(data["did_not_run"])
        + "<h2>Automatic</h2>"
        + rows_table(data["automatic"], forms)
        + page_held.section(data["held_upstream"], data["held_data"], forms)
        + "<h2>Applied in the last 24 h</h2>"
        + _applied(data["applied"])
        + "<h2>Held</h2>"
        + _held(data["held"], params["csrf"], known)
        + "<h2>Open alerts</h2>"
        + _alerts(data["alerts"])
    )
    return 200, html.page("Home", body, params["csrf"], params.get("message"))
