# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Proxmox connection form on /setup (decision 0074 r3): rendering only; `POST /act/hv_cert`
and `POST /act/hv_add` are the actions. Shown only on the unmasked view (so the page source never
holds an address it masked), only with the serve flags, and only when a config version exists.
The secret input never carries a `value` attribute, in any state (0074 r4)."""

from __future__ import annotations

from autohotfix.board import html
from autohotfix.board.html import attr, esc
from autohotfix.hypervisor import cert

FP_OK = "This matches the fingerprint Proxmox shows (Datacenter → node → System → Certificates)"
_BOX = 'type="text" required maxlength="200" autocomplete="off"'


def _hidden(csrf: str, **extra: str) -> str:
    fields = {"csrf": csrf, "back": "/setup", **extra}
    return "".join(
        f'<input type="hidden" name="{attr(k)}" value="{attr(v)}">' for k, v in fields.items()
    )


def form(v, *, csrf: str, pending: tuple[str, bytes] | None) -> str:
    """The connection form for an unmasked view of a page that has a config version; the
    masked view gets a one-line pointer (the pending address stays out of the source)."""
    if v.names is not None:
        return "<p>unmask to add a connection</p>"
    if pending is None:
        return (
            "<h3>Add a Proxmox connection</h3>"
            f'<form class="act" method="post" action="/act/hv_cert">{_hidden(csrf)}'
            '<p><label>URL <input name="url" type="text" required maxlength="200" '
            'autocomplete="off" placeholder="https://&lt;host&gt;:8006"></label></p>'
            '<button type="submit">Read certificate</button></form>'
        )
    url, fp = pending
    return (
        "<h3>Add a Proxmox connection</h3>"
        f'<form class="act" method="post" action="/act/hv_add">'
        f"{_hidden(csrf, url=url, fp_shown=cert.colon_hex(fp))}"
        f"<p>URL <code>{esc(v.addr(url))}</code></p>"
        f"<p>Certificate fingerprint (SHA-256): <code>{esc(cert.colon_hex(fp))}</code></p>"
        f'<p><label><input type="checkbox" name="fp_ok" value="yes"> {esc(FP_OK)}</label></p>'
        '<p><label>or paste it <input name="fingerprint" type="text" maxlength="200" '
        'autocomplete="off"></label></p>'
        f'<p><label>id <input name="id" {_BOX}></label> '
        f'<label>token id <input name="token_id" {_BOX}></label> '
        '<label>secret <input name="secret" type="password" autocomplete="off" required '
        'maxlength="256"></label></p>'
        f"<p>{html.WHO_INPUTS}</p>"
        '<button type="submit">Add</button></form>'
        f'<form class="act" method="post" action="/act/hv_cert">{_hidden(csrf, url="")}'
        '<button type="submit">different URL</button></form>'
    )
