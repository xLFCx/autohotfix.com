# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Web servers and vhosts with health URLs (decision 0054 r1, r4, r9).

Presence is `command -v`; the facts come from `apachectl -S` / `nginx -T` only, never from
config files, and nothing is reloaded or tested. A server that is installed but whose probe
fails makes the whole section ok=False (never "no web"). Only the parsed names, ports, roots
and proxy ports are kept: the dumped nginx text is dropped as it is read (decision 0044).
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from autohotfix.inventory import _apache_s, _nginx_t
from autohotfix.inventory.probes import Section, fail, run_ok
from autohotfix.inventory.trees import FoundTree
from autohotfix.inventory.units import Listeners
from autohotfix.target.runner import Runner, TargetUnreachable

_HOST_RE = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")  # fmt: skip
_LOCAL = ("127.0.0.1", "localhost", "::1")
APACHE_NOTE = "apache -S shows no DocumentRoot/ProxyPass: tree and unit link not inferred"
_SERVERS = (
    ("apache", "apachectl", ["apachectl", "-S"], "apachectl configtest", "apachectl graceful"),
    ("nginx", "nginx", ["nginx", "-T"], "nginx -t", "systemctl reload nginx"),
)


@dataclass(frozen=True)
class VhostFound:
    name: str
    port: int
    root: str | None
    proxy_port: int | None
    tree: str | None
    health: str


@dataclass(frozen=True)
class WebFound:
    server: str
    configtest: str
    reload: str
    vhosts: tuple[VhostFound, ...]


@dataclass(frozen=True)
class WebInventory:
    servers: tuple[WebFound, ...]
    unit_health: dict[str, str]
    skipped: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


def _present(runner: Runner, binary: str) -> tuple[bool | None, str]:
    """(True|False, "") by `command -v` (rc 0 / rc 1 or 127); (None, reason) when it could not
    say."""
    try:
        res = runner.run(["sh", "-c", 'command -v "$1"', "sh", binary], timeout=30.0)
    except TargetUnreachable:
        return None, f"command -v {binary}: unreachable"
    if res.timed_out or res.overflow or res.rc not in (0, 1, 127):
        return None, f"command -v {binary}: " + ("timed out" if res.timed_out else f"rc {res.rc}")
    return res.rc == 0, ""


def _tree_for(root: str | None, trees: tuple[FoundTree, ...]) -> str | None:
    if not root:
        return None
    r = posixpath.normpath(root)
    hits = [t.path for t in trees if t.managed and (r == t.path or r.startswith(t.path + "/"))]
    return max(hits, key=len) if hits else None


def _owner(port: int, ls: Listeners) -> tuple[str | None, str]:
    """(unit, "") for exactly one owner of a fully attributed port, else (None, why)."""
    if any(re.match(rf"port {port}\b", n) for n in ls.unattributed):
        return None, f"port {port} has an unattributed listener"
    units = sorted(u for u, ports in ls.ports.items() if port in ports)
    if len(units) == 1:
        return units[0], ""
    return None, f"no unit owns port {port}" if not units else f"port {port} has several owners"


def _proxy_port(target: str | None) -> int | None:
    if not target:
        return None
    try:
        u = urlsplit(target)
        return u.port if u.hostname in _LOCAL else None
    except ValueError:
        return None


def _url(name: str, port: int, ssl: bool) -> str:
    scheme = "https" if ssl or port == 443 else "http"
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{name}/" if port == default else f"{scheme}://{name}:{port}/"


def _collect(raw, skipped: list[str]):
    """name -> ({port: ssl}, root, proxy target), names validated and lower-cased."""
    by: dict[str, tuple[dict[int, bool], str | None, str | None]] = {}
    for name, listens, root, proxy in raw:
        if not _HOST_RE.fullmatch(name):
            skipped.append(f"vhost name {name[:60]!r} is not a plain host name")
            continue
        ports, r0, p0 = by.get(name.lower(), ({}, None, None))
        for port, ssl in listens:
            ports[port] = ports.get(port, False) or ssl
        by[name.lower()] = (ports, r0 or root, p0 or proxy)
    return by


def _build(server: str, raw, trees, ls, skipped, notes, unit_health) -> tuple[VhostFound, ...]:
    out = []
    for name, (ports, root, proxy) in sorted(_collect(raw, skipped).items()):
        if not ports:
            skipped.append(f"vhost {name}: listens only on a unix socket: no health URL")
            continue
        port = 443 if 443 in ports else 80 if 80 in ports else min(ports)
        health = _url(name, port, ports[port])
        pp = _proxy_port(proxy)
        if pp is not None:
            unit, why = _owner(pp, ls)
            if unit is None:
                notes.append(f"{server} vhost {name}: proxy to port {pp} not linked: {why}")
            elif unit in unit_health:
                notes.append(f"{server} vhost {name}: {unit} already has a health URL")
            else:
                unit_health[unit] = health
        out.append(VhostFound(name, port, root, pp, _tree_for(root, trees), health))
    return tuple(out)


def read(runner: Runner, found: tuple[FoundTree, ...], listeners: Listeners) -> Section:
    servers: list[WebFound] = []
    skipped: list[str] = []
    notes: list[str] = []
    unit_health: dict[str, str] = {}
    for server, binary, argv, configtest, reload in _SERVERS:
        there, why = _present(runner, binary)
        if there is None:
            return fail(why)
        if not there:
            continue
        res, why = run_ok(runner, argv, " ".join(argv))
        if res is None:
            return fail(why)
        text = res.stdout.decode("utf-8", "replace")
        try:
            if server == "apache":
                raw = [(n, ((p, False),), None, None) for n, p in _apache_s.parse(text).vhosts]
                notes.append(APACHE_NOTE)
            else:
                dump = _nginx_t.parse(text)
                notes += dump.unknown
                raw = []
                for srv in dump.servers:
                    label = ",".join(srv.names[:3]) or "(no server_name)"
                    notes += [f"nginx vhost {label}: {n}" for n in srv.notes]
                    ls_ = srv.listens or (() if srv.unix_only else ((80, False),))
                    raw += [(n, ls_, srv.root, srv.proxy_pass) for n in srv.names]
        except ValueError as e:
            return fail(str(e))
        vhosts = _build(server, raw, found, listeners, skipped, notes, unit_health)
        servers.append(WebFound(server, configtest, reload, vhosts))
    note = "; ".join([*skipped, *notes])
    return Section(
        True, WebInventory(tuple(servers), unit_health, tuple(skipped), tuple(notes)), note
    )


def proposal(inv: WebInventory) -> list[dict]:
    """The `web` value in the config's own shape, for `propose.host_values(web=...)`."""
    return [
        {
            "server": w.server, "configtest": w.configtest, "reload": w.reload,
            "vhosts": [
                {k: v for k, v in (("name", x.name), ("health", x.health), ("tree", x.tree))
                 if v is not None}
                for x in w.vhosts
            ],
        }
        for w in inv.servers
    ]  # fmt: skip


def evidence(inv: WebInventory) -> dict:
    """The facts behind the proposal (decision 0054 r7); parsed fields only, no raw text."""
    return {
        "servers": [
            {
                "server": w.server,
                "vhosts": [
                    {"name": x.name, "port": x.port, "root": x.root, "proxy_port": x.proxy_port}
                    for x in w.vhosts
                ],
            }
            for w in inv.servers
        ],
        "unit_health": dict(inv.unit_health),
        "notes": [*inv.skipped, *inv.notes],
    }
