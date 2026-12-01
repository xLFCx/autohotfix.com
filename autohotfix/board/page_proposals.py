# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The proposals page (decision 0070 r1, r2): every open config proposal, oldest first.

Each row shows the id, source, host, path, the value as one line of JSON cut at 200 characters
with "…" (the `proposals list` form, `_proposal_text`), the config version it was made
against or `-`, and its state: `ready`, or `stale: <what to do>` (`approve`'s own text, 0054
r7). A value key named like a secret (0044) shows as "<secret>" at any depth, and the value
is free text to the redactor, so an address in it never reaches the page (0068 r7, 0070 r2).
"""

from __future__ import annotations

from autohotfix import _person
from autohotfix._proposal_text import cut, line
from autohotfix.approve import stale_text
from autohotfix.board import html
from autohotfix.board._hv_roles import role_names, role_text
from autohotfix.board.html import esc

HEAD = ["id", "source", "host", "path", "value", "made against", "state"]
SECRET = "<secret>"
# The form's first submit button, disabled: Enter in a text field (implicit submission) then
# submits nothing, so it can neither approve nor reject (final review I1).
_NO_ENTER = '<button type="submit" disabled hidden aria-hidden="true"></button>'
_BUTTONS = (("proposals_approve", "Approve chosen"), ("proposals_reject", "Reject chosen"))


def _masked(value: object) -> object:
    """`value` with the value of every secret-named key (any depth) replaced by "<secret>"."""
    if isinstance(value, dict):
        return {
            k: SECRET if isinstance(k, str) and k.lower() in _person.SECRET_KEYS else _masked(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_masked(v) for v in value]
    return value


def _storages(evidence: object) -> str:
    """` · storages: <node>/<storage>: <type>, <roles>; ...` from `hv_add`'s evidence (0074 r10),
    or "" when the evidence holds no list of storage dicts. Roles are worded as in the message."""
    rows = evidence.get("storages") if isinstance(evidence, dict) else None
    if not isinstance(rows, list) or not rows or not all(isinstance(r, dict) for r in rows):
        return ""
    parts = [
        f"{r.get('node')}/{r.get('storage')}: {r.get('type')}, "
        f"{role_text(role_names(r.get('snapshot'), r.get('backup')))}"
        for r in rows
    ]
    return " · storages: " + "; ".join(parts)


def _value(value: object, evidence: object = None) -> str:
    """Secrets masked, then the WHOLE line address-redacted, then cut (fix round 1 I1): a cut
    first could leave part of an address that the redactor no longer matches. A storage summary
    from the evidence (0074 r10) follows, redacted and cut on its own."""
    try:
        text = line(_masked(value))
    except RecursionError:
        return "<the value nests too deep to show>"
    redact = html.current_redactor()

    def one(t: str) -> str:
        return cut(redact.free(t) if redact is not None else t)

    # the storage summary has its own 200-character budget: a real hv_add value alone is
    # longer than 200, so one cut over both would hide it (spec section 5)
    return one(text) + (one(extra) if (extra := _storages(evidence)) else "")


def _base(p) -> object:
    base = p.evidence.get("base_version") if isinstance(p.evidence, dict) else None
    return base if isinstance(base, int) and not isinstance(base, bool) else None


def _state(p, live_n: int) -> str:
    """`approve.stale_text` is the one stale rule (0054 r7, 0060 r4)."""
    return "ready" if (todo := stale_text(p, live_n)) is None else f"stale: {todo}"


def table(props: list, live_n: int) -> str:
    """The open proposals as one table (also on `/hosts/<id>`), or "none"."""
    if not props:
        return "<p>none</p>"
    rows = [
        [p.id, p.source, p.host_id or "-", p.path, html.Free(_value(p.value, p.evidence)),
         "-" if (b := _base(p)) is None else b, _state(p, live_n)]
        for p in props
    ]  # fmt: skip
    return html.table(HEAD, rows)


def form(props: list, live_n: int, csrf: str, back: str) -> str:
    """One form for `props` (decision 0070 r3, r4): a checkbox `p<id>` each (value "1", never
    pre-checked), the page's config version as `base_version`, by and reason, and two buttons
    that each post to their own action through `formaction`, so the CSRF token and Origin
    rules of 0069 r4 are the same. "ready" is no promise: approve checks every rule again."""
    if not props:
        return ""
    fields = {"base_version": live_n, "csrf": csrf, "back": back}
    hidden = "".join(
        f'<input type="hidden" name="{html.attr(k)}" value="{html.attr(v)}">'
        for k, v in fields.items()
    )
    boxes = "".join(
        f'<label><input type="checkbox" name="p{html.attr(p.id)}" value="1"> '
        f"proposal {esc(p.id)}</label> "
        for p in props
    )
    buttons = "".join(
        f'<button type="submit" formaction="/act/{name}">{esc(label)}</button> '
        for name, label in _BUTTONS
    )
    note = "<p>Approve checks every rule again: a ready proposal can still be refused.</p>"
    return (
        f'{note}<form class="act" method="post" action="/act/proposals_approve">{hidden}'
        f"{boxes}{html.WHO_INPUTS}{_NO_ENTER}{buttons}</form>"
    )


def render(ctx, store, cfg, params) -> tuple[int, str]:
    props = params["proposals"]  # read once per request by the app
    body = f"<p>The live config is config version {esc(cfg.version)}.</p>" + table(
        props, cfg.version
    )
    body += form(props, cfg.version, params["csrf"], "/proposals")  # 0070 r3
    return 200, html.page("Proposals", body, params["csrf"], params.get("message"))
