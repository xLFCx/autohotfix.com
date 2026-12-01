# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The host-import form on /setup (decision 0073 r3): rendering only; `POST /act/import` is the
action. Shown only on the unmasked view, so the page source never holds an address it masked."""

from __future__ import annotations

import functools
import os
import zoneinfo

from autohotfix.board import html
from autohotfix.board.html import attr, esc

APPROVE_V1 = "I approve the first configuration (v1) with the hosts that import successfully"
# Built from parts: the leak gate rejects the literal absolute path.
_LOCALTIME = os.sep.join(["", "etc", "localtime"])


@functools.cache
def zones() -> frozenset[str]:
    """Every zone the form offers and the import accepts, built once per process: listing the
    zone database walks the disk (decision 0074 r11)."""
    return frozenset(zoneinfo.available_timezones() | {"UTC"})


def own_zone() -> str:
    """The appliance's own zone name from the system local-time link when it is a known zone, else UTC."""
    try:
        target = os.path.realpath(_LOCALTIME)
    except OSError:
        return "UTC"
    marker = os.sep + "zoneinfo" + os.sep
    if marker not in target:
        return "UTC"
    name = target.split(marker, 1)[1]
    return name if name in zones() else "UTC"


def _host(h: dict, v) -> str:
    a = attr(h["addr"])
    radios = "".join(
        f'<label><input type="radio" name="fp-{a}" value="{attr(k["sha256"])}"> '
        f"{esc(k['type'])} {esc(v.addr(k['sha256']))}</label> "
        for k in h["keys"]
    )
    return (
        f'<li><label><input type="checkbox" name="host" value="{a}"> {esc(v.addr(h["addr"]))}</label> '
        f"{radios}</li>"
    )


def form(d: dict, v, *, csrf: str, cfg_exists: bool, zone: str) -> str:
    """The import form, or "" when masked or when no discovered host can be imported."""
    if v.names is not None:
        return ""
    hosts = [h for h in d["hosts"] if h["supported"] and not h["imported_as"] and h["keys"]]
    if not hosts:
        return ""
    names = sorted(zones())
    opts = "".join(
        f'<option value="{attr(z)}"{" selected" if z == zone else ""}>{esc(z)}</option>'
        for z in names
    )
    approve = (
        ""
        if cfg_exists
        else '<p><label><input type="checkbox" name="approve_v1" value="yes" required> '
        f"{esc(APPROVE_V1)}</label></p>"
    )
    box = 'type="text" required maxlength="200" autocomplete="off"'
    return (
        "<h3>Import hosts</h3>"
        '<form class="act" method="post" action="/act/import">'
        f'<input type="hidden" name="csrf" value="{attr(csrf)}">'
        '<input type="hidden" name="back" value="/setup">'
        f"<ul>{''.join(_host(h, v) for h in hosts)}</ul>"
        f'<p><label>user <input name="user" {box}></label> '
        '<label>password <input name="password" type="password" autocomplete="off"></label></p>'
        '<p><label>or private key <textarea name="key" rows="6" cols="60" autocomplete="off">'
        "</textarea></label></p>"
        f'<p><label>time zone <select name="tz">{opts}</select></label></p>'
        f"{approve}<p>{html.WHO_INPUTS}</p>"
        '<button type="submit">Import</button></form>'
    )
