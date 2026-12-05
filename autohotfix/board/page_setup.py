# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Setup page (decision 0072): what discover found, what import did, the hypervisors, the
alert channels (launch review B8, `page_setup_notify`) and what each host still needs. Read-only. The one page that shows this environment's own addresses
(`html.Shown`, never address-redacted); `?mask=1` swaps each for a numbered label first.
Free text (a why, a reason, an OS guess) stays `html.Free`, so it is still redacted (0068 r7)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from urllib.parse import parse_qs, urlsplit

from autohotfix.board import (
    _hostaccess,
    html,
    page_setup_hv,
    page_setup_import,
    page_setup_net,
    page_setup_notify,
)
from autohotfix.board._guard import read
from autohotfix.board.html import Free, Shown, esc
from autohotfix.inventory import batch
from autohotfix.views.names import EMBEDDED, MIN_OWN, address_named, own_addresses
from autohotfix.views.setup import setup

DISCOVER_CMD = "autohotfix discover --state &lt;state&gt; --cidr &lt;cidr&gt;"
IMPORT_CMD = (  # the real flags of `autohotfix import`; the address is a placeholder
    "autohotfix import --state &lt;state&gt; --config-dir &lt;config-dir&gt; "
    "--keys-dir &lt;keys-dir&gt; --known-hosts &lt;known-hosts&gt; --tz &lt;tz&gt; "
    "--user &lt;user&gt; --host-key &lt;addr&gt;=SHA256:&lt;fingerprint&gt; "
    "--password-stdin &lt;addr&gt;"
)
OWN_LABEL = "also scan this appliance's own subnets"
INVENTORY_LINE = (
    "Each host takes up to a few minutes; the board stops starting new hosts after 10 minutes. "
    "To run the hosts not started, untick the hosts that finished and submit again."
)
_EMBEDDED = EMBEDDED  # shared with the start warning, so the two cannot drift
_MAC = re.compile(r"[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}")  # no boundary: z_aa:bb:..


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
    out += [i["user"] for i in d["imports"]] + page_setup_net.texts(d["safety_choices"])
    return [t for t in out if t]


def _ids(d: dict) -> list[str]:
    """Every host id and hypervisor id/cluster the page renders (text or link)."""
    out = [h["imported_as"] for h in d["hosts"]] + [i["host"] for i in d["imports"]]
    out += [h["id"] for h in d["hypervisors"]]
    out += [n["host"] for n in d["safety_nets"]] + [n["hypervisor"] for n in d["safety_nets"]]
    out += [n["host"] for n in d["next"]] + [n["backup_storage"] for n in d["safety_nets"]]
    out += page_setup_net.ids(d["safety_choices"])
    return [i for i in out if isinstance(i, str)]


def _labels(d: dict, named: Sequence[str] = (), own: Sequence[str] = ()) -> dict[str, str]:
    """addr-N for every distinct address on the page, numbered in sorted order. `named` are the
    Names section's ids, which may appear nowhere else (a hypervisor no host uses)."""
    found = {h["addr"] for h in d["hosts"]} | {i["addr"] for i in d["imports"]}
    found |= {h["addr"] for h in d["hypervisors"] if h["addr"]}
    found |= {p["addr"] for p in d.get("proposed", ()) if p["addr"]}
    found |= {_net(c)[0] for r in d["runs"] for c in r["cidrs"]}
    for t in _free_texts(d):
        found |= set(_EMBEDDED.findall(t))
    found |= {k for k in own if not _EMBEDDED.fullmatch(k)}  # a hostname or IPv6 inside an id
    for i in [*_ids(d), *named]:
        found |= set(_EMBEDDED.findall(i))  # an id may be, or contain, an address
    return {a: f"addr-{n}" for n, a in enumerate(sorted(found, key=_order), 1)}


class _View:
    """How one request shows an address, CIDR, MAC or free text: as it is, or masked."""

    def __init__(
        self, d: dict, mask: bool, named: Sequence[str] = (), own: Sequence[str] = ()
    ) -> None:
        self.names = _labels(d, named, own) if mask else None
        keys = sorted(
            (k for k in own if len(k) >= MIN_OWN and not _EMBEDDED.fullmatch(k)), key=len,
            reverse=True,
        )  # fmt: skip
        self._keys = {k.lower(): self.names.get(k, "masked") for k in keys} if mask else {}
        self._key_re = re.compile("|".join(map(re.escape, keys)), re.IGNORECASE) if keys else None

    def ident(self, i: str | None) -> str:
        """A host id, connection id or storage name; masked, each address in it is its addr-N
        label (`h-addr-1`), so neither the text nor a link built from it holds an address."""
        if not i:
            return "-" if i is None else i
        if self.names is None:
            return i
        if self._key_re:  # a hostname or IPv6 address inside the id, longest first
            i = self._key_re.sub(lambda m: self._keys[m.group().lower()], i)
        i = _EMBEDDED.sub(lambda m: self.names.get(m.group(), "masked"), i)
        return "masked" if any(k in i.lower() for k in self._keys) else i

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
        return Free(self.mask_text(t))

    def mask_text(self, t: str) -> str:
        """Free text as shown: unchanged, or with each address its label and each MAC masked."""
        if self.names is None:
            return t
        return _MAC.sub("masked", _EMBEDDED.sub(lambda m: self.names.get(m.group(), "masked"), t))


def _scan_form(v: _View, ctx, csrf: str) -> str:
    """The discover form (decision 0076 r1, r2): only with the serve flags, only unmasked;
    masked it says "unmask to scan". Without the flags: "" (the page keeps its bytes)."""
    if ctx is None or ctx.importer is None:
        return ""
    if v.names is not None:
        return "<p>unmask to scan</p>"
    return (
        "<h3>Scan</h3>"
        '<form class="act" method="post" action="/act/discover">'
        f'<input type="hidden" name="csrf" value="{html.attr(csrf)}">'
        "<p><label>CIDRs, one per line (up to 4) "
        '<textarea name="cidr" rows="4" cols="40" autocomplete="off"></textarea></label></p>'
        '<p><label><input type="checkbox" name="own" value="yes"> '
        f"{esc(OWN_LABEL)}</label></p>"
        f"<p>{html.WHO_INPUTS}</p>"
        '<button type="submit">Scan</button></form>'
    )


def _discover(d: dict, v: _View, ctx=None, csrf: str = "", cfg_exists: bool = True) -> str:
    out = f"<h2>Discover</h2><p>Run <code>{DISCOVER_CMD}</code></p>"
    if not d["runs"]:
        out += "<p>no scan has run yet</p>"
    else:
        rows = [
            [r["at"], "ok" if r["outcome"] == "ok" else "did not run", v.cidrs(r["cidrs"]),
             "-" if r["addresses"] is None else r["addresses"],
             "-" if r["ssh_hosts"] is None else r["ssh_hosts"],
             v.text(r["reason"])]
            for r in d["runs"]
        ]  # fmt: skip
        out += html.table(["at", "outcome", "scanned", "addresses", "ssh hosts", "reason"], rows)
    out += _scan_form(v, ctx, csrf)
    if not d["hosts"]:
        return out + ("<p>no host with SSH found</p>" if d["runs"] else "")
    rows = [
        [v.addr(h["addr"]), v.text(h["os_guess"]), "yes" if h["supported"] else "no",
         Shown(", ".join(f"{k['type']} {k['sha256']}" for k in h["keys"]) or "-"),
         v.mac(h["mac"]), h["seen_at"],
         f"imported as {v.ident(h['imported_as'])}" if h["imported_as"] else "-"]
        for h in d["hosts"]
    ]  # fmt: skip
    heads = ["address", "OS guess", "supported", "host keys", "MAC", "seen", "state"]
    out += html.table(heads, rows)
    if ctx is None or ctx.importer is None:
        return out
    if v.names is not None:
        return out + "<p>unmask to import</p>"
    return out + page_setup_import.form(
        d, v, csrf=csrf, cfg_exists=cfg_exists, zone=page_setup_import.own_zone()
    )


def _import(d: dict, v: _View) -> str:
    out = f"<h2>Import</h2><p>Run <code>{IMPORT_CMD}</code></p>"
    if not d["imports"]:
        return out + "<p>nothing imported yet</p>"
    rows = []
    for i in d["imports"]:
        if i["ok"]:
            what = f"imported as {v.ident(i['host'])}"
            more = v.text(f"{i['user'] or '-'}, {i['os'] or '-'}")
        else:
            what, more = f"failed at {i['step'] or '-'}", v.text(i["why"])
        rows.append([i["at"], what, v.addr(i["addr"]), more])
    return out + html.table(["at", "result", "address", "detail"], rows)


def _inventory(v: _View, ctx, cfg, store, csrf: str) -> str:
    """The Inventory section (decision 0076 r1, r3): only with the serve flags and a config
    version; masked it says "unmask to run inventory". One checkbox per target (config hosts
    in config order, then proposal-only hosts, suffixed "(proposed)"), all ticked."""
    if ctx is None or ctx.importer is None or cfg is None:
        return ""
    out = "<h2>Inventory</h2>"
    if v.names is not None:
        return out + "<p>unmask to run inventory</p>"
    targets = batch.targets(store, cfg)
    if not targets:
        return out + "<p>no host to inventory</p>"
    configured = {h.id for h in cfg.hosts}
    boxes = "".join(
        f'<label><input type="checkbox" name="host" value="{html.attr(hid)}" checked> '
        f"{esc(hid)}{'' if hid in configured else ' (proposed)'}</label> "
        for hid, _, _ in targets
    )
    return (
        out
        + '<form class="act" method="post" action="/act/inventory">'
        + f'<input type="hidden" name="csrf" value="{html.attr(csrf)}">'
        + f"<p>{boxes}</p>"
        + f"<p>{html.WHO_INPUTS}</p>"
        + '<button type="submit">Run inventory</button></form>'
        + f"<p>{esc(INVENTORY_LINE)}</p>"
    )


_HV_PATH = re.compile(r"hypervisors\[(.+)\]")
_KINDS = ("proxmox", "vmware", "hyperv")


def _proposed(props: Sequence) -> list[dict]:
    """The open `hypervisors[<id>]` proposals as {id, proposal, addr, kind} (0074 r10); `addr`
    is the URL's host, or None when the value holds none; `kind` is the value's own when it is
    a known kind, else "-"."""
    out = []
    for p in props:
        m = _HV_PATH.fullmatch(p.path or "")
        if m is None:
            continue
        url = p.value.get("url") if isinstance(p.value, dict) else None
        try:
            host = urlsplit(url).hostname if isinstance(url, str) else None
        except ValueError:
            host = None
        kind = p.value.get("kind") if isinstance(p.value, dict) else None
        kind = kind if isinstance(kind, str) and kind in _KINDS else "-"
        out.append({"id": m.group(1), "proposal": p.id, "addr": host, "kind": kind})
    return out


def _hypervisors(
    d: dict, v: _View, proposed: Sequence[dict] = (), form: str = "", net: str = ""
) -> str:
    out = "<h2>Hypervisors</h2>"
    if not d["hypervisors"] and not proposed:
        return out + "<p>none configured</p>" + net + form
    rows = [[v.ident(h["id"]), h["kind"], v.addr(h["addr"])] for h in d["hypervisors"]]
    heads = ["connection", "kind", "address"]
    if proposed:  # a 4th column only then, so the page is unchanged otherwise
        rows = [[*r, "configured"] for r in rows]
        rows += [
            [v.ident(p["id"]), p["kind"], v.addr(p["addr"]),
             f"proposed (#{p['proposal']}), approve on Proposals"]
            for p in proposed
        ]  # fmt: skip
        heads.append("state")
    out += html.table(heads, rows)
    rows = [
        [
            v.ident(n["host"]),
            v.ident(n["hypervisor"]),
            n["pre_risky"],
            v.ident(n["backup_storage"] or None),
        ]
        for n in d["safety_nets"]
    ]
    return (
        out
        + html.table(["host", "connection", "before risky work", "backup storage"], rows)
        + net
        + form
    )


def _names(named: list[str], v: _View) -> str:
    """Ids that embed an address; /setup shows them as written, like every address here."""
    if not named:
        return ""
    items = "".join(
        f"<li>{esc(Shown(v.ident(i)))}: this name contains an address. The mask cannot hide it on "
        "other pages; rename it in the config.</li>"
        for i in named
    )
    return f"<h2>Names</h2><ul>{items}</ul>"


_LINKS = {"inventory": "/hosts/{}", "sign off": "/hosts/{}", "watch": "/observation"}


def _next(d: dict, v: _View) -> str:
    items = ""
    for n in d["next"]:
        hid = v.ident(n["host"])
        link = "/hosts" if hid != n["host"] else "/hosts/" + html.attr(hid)  # masked id: no id
        steps = ", ".join(
            f'<a href="{_LINKS[s].replace("/hosts/{}", link)}">{esc(s)}</a>' for s in n["steps"]
        )
        items += f"<li>{esc(hid)}: {steps or 'ready'}</li>"
    return "<h2>Next steps</h2>" + (f"<ul>{items}</ul>" if items else "<p>No hosts.</p>")


def _body(
    cfg, store, now, mask: bool, ctx=None, csrf: str = "", props: Sequence = (), token=None
) -> tuple[str, _View]:
    d = setup(cfg, store, now, props)
    flags = ctx is not None and ctx.importer is not None
    proposed = _proposed(props) if flags else []
    d["proposed"] = proposed  # their URL hosts are mask keys like every other address (0074 r10)
    named = address_named(cfg) if cfg is not None else []  # no config version: no Names (0073 r11)
    own = own_addresses(cfg, None) if cfg is not None else []
    own = [*own, *(p["addr"] for p in proposed if p["addr"])]
    v = _View(d, mask, named, own)  # every non-IPv4 addr is a mask key
    link = (
        '<a href="/setup">Show addresses</a>'
        if mask
        else '<a href="/setup?mask=1">Mask addresses</a>'
    )
    hv_form = ""
    if flags:
        hv_form = (
            "<p>import a host first</p>"
            if cfg is None and not mask
            else page_setup_hv.form(
                v, csrf=csrf, pending=_pending(ctx, token) if not mask else None
            )
        )
    page = (
        f"<p>{link}</p>"
        + _discover(d, v, ctx, csrf, cfg is not None)
        + _import(d, v)
        + _inventory(v, ctx, cfg, store, csrf)
        + (_hostaccess.section(ctx, store, cfg, mask, csrf, v.addr) if ctx is not None else "")
        + _hypervisors(d, v, proposed, hv_form, page_setup_net.table(d, v, csrf=csrf))
        + (page_setup_notify.section(ctx, cfg, csrf) if ctx is not None else "")  # B8
    )
    return page + _names(named, v) + _next(d, v), v


def _pending(ctx, token) -> tuple[str, bytes] | None:
    return ctx.sessions.pending_cert(token)


def _masked(query: str) -> bool:
    """Masked when any `mask=1` is present; a query that cannot be parsed is masked too, so
    the mask never silently turns off (0072 r4)."""
    try:
        return "1" in parse_qs(query, max_num_fields=20).get("mask", [])
    except ValueError:
        return True


def render(ctx, store, cfg, params) -> tuple[int, str]:
    mask = _masked(params.get("query", ""))
    body, v = read(
        lambda: _body(
            cfg, store, ctx.clock(), mask, ctx, params["csrf"],
            params.get("proposals", ()), params.get("session_token"),
        )
    )  # fmt: skip
    msg = params.get("message")
    return 200, html.page("Setup", body, params["csrf"], msg and v.mask_text(msg))
