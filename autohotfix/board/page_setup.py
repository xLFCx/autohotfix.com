# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Setup page (decision 0072): what discover found, what import did, the hypervisors and
what each host still needs. Read-only. The one page that shows this environment's own addresses
(`html.Shown`, never address-redacted); `?mask=1` swaps each for a numbered label first.
Free text (a why, a reason, an OS guess) stays `html.Free`, so it is still redacted (0068 r7)."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qs

from autohotfix.board import html
from autohotfix.board._guard import read
from autohotfix.board.html import Free, Shown, esc
from autohotfix.views.setup import setup

DISCOVER_CMD = "autohotfix discover --state &lt;state&gt; --cidr &lt;cidr&gt;"
IMPORT_CMD = (  # the real flags of `autohotfix import`; the address is a placeholder
    "autohotfix import --state &lt;state&gt; --config-dir &lt;config-dir&gt; "
    "--keys-dir &lt;keys-dir&gt; --known-hosts &lt;known-hosts&gt; --tz &lt;tz&gt; "
    "--user &lt;user&gt; --host-key &lt;addr&gt;=SHA256:&lt;fingerprint&gt; "
    "--password-stdin &lt;addr&gt;"
)
_IPV4 = re.compile(r"(?<![0-9A-Za-z_])\d{1,3}(?:\.\d{1,3}){3}(?![0-9A-Za-z_])")
_MAC = re.compile(r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b")


def _order(a: str) -> tuple:
    try:
        return (0, int(ipaddress.IPv4Address(a)), "")
    except ValueError:
        return (1, 0, a)


def _net(cidr: str) -> tuple[str, int]:
    n = ipaddress.ip_network(cidr, strict=False)  # ValueError: cannot tell
    return str(n.network_address), n.prefixlen


def _free_texts(d: dict) -> list[str]:
    out = [r["reason"] for r in d["runs"]] + [i["why"] for i in d["imports"]]
    out += [i["os"] for i in d["imports"]] + [h["os_guess"] for h in d["hosts"]]
    out += [i["user"] for i in d["imports"]]
    return [t for t in out if t]


def _labels(d: dict) -> dict[str, str]:
    """addr-N for every distinct address on the page, numbered in sorted order."""
    found = {h["addr"] for h in d["hosts"]} | {i["addr"] for i in d["imports"]}
    found |= {h["addr"] for h in d["hypervisors"] if h["addr"]}
    found |= {_net(c)[0] for r in d["runs"] for c in r["cidrs"]}
    for t in _free_texts(d):
        found |= set(_IPV4.findall(t))
    return {a: f"addr-{n}" for n, a in enumerate(sorted(found, key=_order), 1)}


class _View:
    """How one request shows an address, CIDR, MAC or free text: as it is, or masked."""

    def __init__(self, d: dict, mask: bool) -> None:
        self.names = _labels(d) if mask else None

    def addr(self, a: str | None) -> object:
        if a is None:
            return "-"
        return Shown(a if self.names is None else self.names.get(a, "masked"))

    def cidrs(self, cs: list[str]) -> object:
        if self.names is None:
            return Shown(", ".join(cs) or "-")
        parts = [
            f"{self.names.get(_net(c)[0], 'addr-x').replace('addr', 'net')}/{_net(c)[1]}"
            for c in cs
        ]
        return Shown(", ".join(parts) or "-")

    def mac(self, m: str | None) -> object:
        return "-" if m is None else Shown(m if self.names is None else "masked")

    def text(self, t: str | None) -> object:
        if not t:
            return "-"
        if self.names is not None:
            t = _MAC.sub("masked", _IPV4.sub(lambda m: self.names.get(m.group(), "masked"), t))
        return Free(t)


def _discover(d: dict, v: _View) -> str:
    out = f"<h2>Discover</h2><p>Run <code>{DISCOVER_CMD}</code></p>"
    if not d["runs"]:
        out += "<p>no scan has run yet</p>"
    else:
        rows = [
            [r["at"], "ok" if r["outcome"] == "ok" else "did not run", v.cidrs(r["cidrs"]),
             r["addresses"], "-" if r["ssh_hosts"] is None else r["ssh_hosts"],
             v.text(r["reason"])]
            for r in d["runs"]
        ]  # fmt: skip
        out += html.table(["at", "outcome", "scanned", "addresses", "ssh hosts", "reason"], rows)
    if not d["hosts"]:
        return out + ("<p>no host with SSH found</p>" if d["runs"] else "")
    rows = [
        [v.addr(h["addr"]), v.text(h["os_guess"]), "yes" if h["supported"] else "no",
         Shown(", ".join(f"{k['type']} {k['sha256']}" for k in h["keys"]) or "-"),
         v.mac(h["mac"]), h["seen_at"],
         f"imported as {h['imported_as']}" if h["imported_as"] else "-"]
        for h in d["hosts"]
    ]  # fmt: skip
    heads = ["address", "OS guess", "supported", "host keys", "MAC", "seen", "state"]
    return out + html.table(heads, rows)


def _import(d: dict, v: _View) -> str:
    out = f"<h2>Import</h2><p>Run <code>{IMPORT_CMD}</code></p>"
    if not d["imports"]:
        return out + "<p>nothing imported yet</p>"
    rows = []
    for i in d["imports"]:
        if i["ok"]:
            what = f"imported as {i['host']}"
            more = v.text(f"{i['user'] or '-'}, {i['os'] or '-'}")
        else:
            what, more = f"failed at {i['step'] or '-'}", v.text(i["why"])
        rows.append([i["at"], what, v.addr(i["addr"]), more])
    return out + html.table(["at", "result", "address", "detail"], rows)


def _hypervisors(d: dict, v: _View) -> str:
    out = "<h2>Hypervisors</h2>"
    if not d["hypervisors"]:
        return out + "<p>none configured</p>"
    rows = [[h["id"], h["kind"], v.addr(h["addr"])] for h in d["hypervisors"]]
    out += html.table(["connection", "kind", "address"], rows)
    rows = [[n["host"], n["hypervisor"], n["pre_risky"], n["backup_storage"] or "-"]
            for n in d["safety_nets"]]  # fmt: skip
    return out + html.table(["host", "connection", "before risky work", "backup storage"], rows)


_LINKS = {"inventory": "/hosts/{}", "sign off": "/hosts/{}", "watch": "/observation"}


def _next(d: dict) -> str:
    items = ""
    for n in d["next"]:
        steps = ", ".join(
            f'<a href="{_LINKS[s].format(html.attr(n["host"]))}">{esc(s)}</a>' for s in n["steps"]
        )
        items += f"<li>{esc(n['host'])}: {steps or 'ready'}</li>"
    return "<h2>Next steps</h2>" + (f"<ul>{items}</ul>" if items else "<p>No hosts.</p>")


def _body(cfg, store, now, mask: bool) -> str:
    d = setup(cfg, store, now)
    v = _View(d, mask)
    link = (
        '<a href="/setup">Show addresses</a>'
        if mask
        else '<a href="/setup?mask=1">Mask addresses</a>'
    )
    return f"<p>{link}</p>" + _discover(d, v) + _import(d, v) + _hypervisors(d, v) + _next(d)


def _masked(query: str) -> bool:
    """Masked when any `mask=1` is present; a query that cannot be parsed is masked too, so
    the mask never silently turns off (0072 r4)."""
    try:
        return "1" in parse_qs(query, max_num_fields=20).get("mask", [])
    except ValueError:
        return True


def render(ctx, store, cfg, params) -> tuple[int, str]:
    mask = _masked(params.get("query", ""))
    body = read(lambda: _body(cfg, store, ctx.clock(), mask))
    return 200, html.page("Setup", body, params["csrf"], params.get("message"))
