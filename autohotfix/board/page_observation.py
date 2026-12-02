# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Observation page (decision 0071): per host the `observe status` fields, the 24-hour
busyness strip and the window preview. Free text goes through `html.Free` (0068 r7).

The forms of decision 0076 r4, each posting `back=/observation`: per host "Start observing"
(an observed host's form says the current period is discarded), "Propose windows" for a host
whose period has ended, and "Propose for all finished" at the top when any host has."""

from __future__ import annotations

from autohotfix.board import html
from autohotfix.board._guard import read
from autohotfix.board.html import Free, esc
from autohotfix.views import observation

BACK = "/observation"
RESTART = "restart observation (the current period is discarded)"
_HOURS = (
    '<label>hours <input type="number" name="hours" value="48" min="1" max="720" required></label> '
)


def _start_form(host_id: str, observed: bool, csrf: str) -> str:
    """`observe_start` for one host: the hours box (default 48), who and why (0076 r4)."""
    form = html.action_form("observe_start", {"host": host_id}, "Start observing", csrf, BACK)
    form = form.replace(html.WHO_INPUTS, _HOURS + html.WHO_INPUTS, 1)
    title = RESTART if observed else "start observation"
    return f"<h3>{esc(title)}</h3>{form}"


def _propose_form(host_id: str, csrf: str) -> str:
    return html.action_form("observe_propose", {"host": host_id}, "Propose windows", csrf, BACK)


def _spans(spans) -> str:
    """Escaped `a-b, c-d`; ValueError/TypeError unless a list of 2-item lists of str."""
    if not isinstance(spans, (list, tuple)):
        raise TypeError("windows value is not a list")
    for sp in spans:
        if not (isinstance(sp, (list, tuple)) and len(sp) == 2):
            raise ValueError("window span is not a pair")
        if not all(isinstance(x, str) for x in sp):
            raise ValueError("window time is not a string")
    return ", ".join(f"{esc(a)}-{esc(b)}" for a, b in spans) or "none"


def _prop_text(prop) -> str | None:
    if prop is None:
        return None
    v = prop.value
    if not isinstance(v, dict):
        raise TypeError("windows proposal value is not a map")
    if "deploy" not in v or "reboot" not in v:
        raise TypeError("windows proposal lacks deploy or reboot")
    return f"Open proposal {esc(prop.id)}: deploy {_spans(v['deploy'])}, " \
        f"reboot {_spans(v['reboot'])}"  # fmt: skip


def _load(ctx, store, cfg, props) -> list[tuple]:
    out = []
    for h in sorted(cfg.hosts, key=lambda x: x.id):
        w = h.windows
        cur = f"deploy {_spans(w.deploy)}; reboot {_spans(w.reboot)}"  # escaped
        prop = next(
            (p for p in props
             if p.source == "observe" and p.path == f"hosts[{h.id}].windows"), None
        )  # fmt: skip
        st = observation.host_status(store, h.id, ctx.clock())
        out.append((h, cur, _prop_text(prop), st, observation.strip(store, h)))
    return out


def _cell(c: dict) -> str:
    if c["score"] is None:
        return '<td class="uncovered">–</td>'
    shade = min(5, int(c["score"]))
    cls = f"s{shade} block" if c["in_block"] else f"s{shade}"
    text = f"{c['score']:.1f}" + (" ▪" if c["in_block"] else "") + (" R" if c["reboot"] else "")
    return f'<td class="{cls}">{esc(text)}</td>'


def _strip(s: dict) -> str:
    head = "".join(f"<th>{c['hour']:02d}</th>" for c in s["cells"])
    row = "".join(_cell(c) for c in s["cells"])
    out = f'<table class="strip"><tr>{head}</tr><tr>{row}</tr></table>'
    out += f"<p>Hours are local time in {esc(s['tz'])}.</p>"
    why = "".join(
        f"<li>{c['hour']:02d}: {esc(Free(c['why']))}</li>" for c in s["cells"] if c["why"]
    )
    return out + (f'<ul class="uncovered-why">{why}</ul>' if why else "")


def _preview(s: dict) -> str:
    p = s["preview"]
    if p is None:
        return f"<p>From the data so far: {esc(Free(s['refusal']))}</p>"
    d, r = esc("-".join(p["deploy"])), esc("-".join(p["reboot"]))
    return f"<p>From the data so far (preview, not a proposal): deploy {d}, reboot {r}</p>"


def _proposal(host_id: str, text: str) -> str:
    return f'<p>{text} (<a href="/hosts/{esc(host_id)}">{esc(host_id)}</a>)</p>'


def _value(key: str, v: object) -> object:
    if v is None:
        return "-"
    if key == "complete":
        return "yes" if v else "no"
    return Free(f"{v}%" if key == "coverage" else v)


def _status(st: dict) -> str:
    keys = ("period_start", "period_end", "got", "expected", "coverage", "last_sample",
            "last_error", "complete", "last_propose_refusal")  # fmt: skip
    rows = [[k.replace("_", " "), _value(k, st[k])] for k in keys]
    return html.table(["field", "value"], rows)


def _section(h, cur: str, prop: str | None, st: dict, s: dict | None, csrf: str) -> str:
    out = f"<h2>{esc(h.id)}</h2><p>Current windows: {cur}</p>"
    out += _status(st)
    if s is None:
        return out + "<p>not observed</p>" + _start_form(h.id, False, csrf)
    out += _strip(s) + _preview(s)
    out += _proposal(h.id, prop) if prop is not None else ""
    out += _propose_form(h.id, csrf) if st["complete"] else ""
    return out + _start_form(h.id, True, csrf)


def render(ctx, store, cfg, params) -> tuple[int, str]:
    got = read(lambda: _load(ctx, store, cfg, params["proposals"]))
    csrf = params["csrf"]
    body = "".join(_section(*g, csrf) for g in got) or "<p>No hosts.</p>"
    if any(g[3]["complete"] for g in got):
        every = html.action_form("observe_propose_all", {}, "Propose for all finished", csrf, BACK)
        body = every + body
    return 200, html.page("Observation", body, params["csrf"], params.get("message"))
