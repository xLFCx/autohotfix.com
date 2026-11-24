# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Shape-first validator that builds the frozen model. First error wins, with its JSON path."""

from __future__ import annotations

import ipaddress
import posixpath
import re
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from autohotfix._ids import HOST_ID_RE
from autohotfix.config.model import (
    Apt,
    Breaker,
    Config,
    Global,
    Health,
    Host,
    Hypervisor,
    Pickup,
    Tree,
    Unit,
    Vhost,
    Web,
    Windows,
)

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
_MISSING = object()

# Fields below reach ssh or a remote shell. Each is shape-checked here, never trusted.
_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")  # RFC 1123
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")  # POSIX portable username
_UNIT_RE = re.compile(r"^[A-Za-z0-9:_.\\@-]+\.(service|socket|timer|target|path|mount)$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")  # hypervisor names, vhost names
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


class Failure(Exception):
    def __init__(self, json_path: str, problem: str) -> None:
        self.json_path = json_path
        self.problem = problem
        super().__init__(f"{json_path}: {problem}")


def _kind(v: Any) -> str:
    return "null" if v is None else type(v).__name__


def _obj(node: Any, path: str, required: tuple[str, ...], optional: tuple[str, ...]) -> dict:
    if not isinstance(node, dict):
        raise Failure(path, f"expected object, got {_kind(node)}")
    for k in node:
        if k not in required and k not in optional:
            raise Failure(f"{path}.{k}", f"unknown key '{k}'")
    for k in required:
        if k not in node:
            raise Failure(path, f"missing required key '{k}'")
    return node


def _list(node: Any, path: str) -> list:
    if not isinstance(node, list):
        raise Failure(path, f"expected list, got {_kind(node)}")
    return node


def _str(node: dict, key: str, path: str, default: Any = _MISSING) -> Any:
    if key not in node:
        return default
    v = node[key]
    if not isinstance(v, str):
        raise Failure(f"{path}.{key}", f"expected string, got {_kind(v)}")
    if not v:
        raise Failure(f"{path}.{key}", "must not be empty")
    return v


def _timestamp(v: str, path: str) -> str:
    try:
        ok = datetime.fromisoformat(v).tzinfo is not None
    except ValueError:
        ok = False
    if not ok:
        raise Failure(path, f"expected ISO-8601 datetime with timezone offset, got '{v}'")
    return v


def _opt_str(node: dict, key: str, path: str) -> str | None:
    if key in node and node[key] is None:
        return None
    return _str(node, key, path, None)


def _bool(node: dict, key: str, path: str, default: bool) -> bool:
    v = node.get(key, default)
    if not isinstance(v, bool):
        raise Failure(f"{path}.{key}", f"expected boolean, got {_kind(v)}")
    return v


def _int(
    node: dict, key: str, path: str, default: Any = _MISSING, lo: int = 0, hi: int | None = None
) -> int:
    v = node.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int):
        raise Failure(f"{path}.{key}", f"expected integer, got {_kind(v)}")
    if v < lo or (hi is not None and v > hi):
        rng = f"{lo}-{hi}" if hi is not None else f">= {lo}"
        raise Failure(f"{path}.{key}", f"out of range (must be {rng}), got {v}")
    return v


def _enum(
    node: dict, key: str, path: str, allowed: tuple[str, ...], default: Any = _MISSING
) -> str:
    v = _str(node, key, path, default)
    if v not in allowed:
        raise Failure(f"{path}.{key}", f"must be one of {', '.join(allowed)}; got '{v}'")
    return v


def _str_list(node: dict, key: str, path: str) -> tuple[str, ...]:
    if key not in node:
        return ()
    items = _list(node[key], f"{path}.{key}")
    for i, s in enumerate(items):
        if not isinstance(s, str) or not s:
            raise Failure(f"{path}.{key}[{i}]", f"expected non-empty string, got {_kind(s)}")
    return tuple(items)


def _items(node: dict, key: str, path: str, build: Callable[[Any, str], Any]) -> tuple:
    if key not in node:
        return ()
    items = _list(node[key], f"{path}.{key}")
    return tuple(build(item, f"{path}.{key}[{i}]") for i, item in enumerate(items))


def _unique(values: list[tuple[str, str]], what: str) -> None:
    """values: (json_path, value) pairs; first repeat fails at the repeat's path."""
    seen: dict[str, str] = {}
    for p, v in values:
        if v in seen:
            raise Failure(p, f"duplicate {what} '{v}' (first at {seen[v]})")
        seen[v] = p


def _addr_key(addr: str) -> str:
    """Canonical form for uniqueness: an IP's compressed text, else the lowercased name."""
    try:
        return str(ipaddress.ip_address(addr))
    except ValueError:
        return addr.lower()


def _addr(v: str, path: str) -> str:
    if v.startswith("-"):
        raise Failure(path, f"must not start with '-', got '{v}'")
    if "%" not in v:
        try:
            ipaddress.ip_address(v)
            return v
        except ValueError:
            pass
    labels = v.split(".")
    if (
        len(v) > 253
        or not all(_LABEL_RE.fullmatch(lbl) for lbl in labels)
        or labels[-1].isdigit()  # RFC 3696 s2: a dotted all-numeric name is a bad IP
    ):
        raise Failure(path, f"expected an IPv4/IPv6 address or an RFC 1123 hostname, got {v!r}")
    return v


def _user(v: str, path: str) -> str:
    if not _USER_RE.fullmatch(v):
        raise Failure(path, f"expected a POSIX username ([a-z_][a-z0-9_-]{{0,31}}), got {v!r}")
    return v


def _unit_name(v: str, path: str) -> str:
    if len(v) > 255 or v.startswith("-") or not _UNIT_RE.fullmatch(v):
        raise Failure(
            path,
            f"expected a systemd unit name ending in .service/.socket/.timer/.target/.path/"
            f".mount, got {v!r}",
        )
    return v


def _abs_path(v: str, path: str) -> str:
    parts = v.split("/")[1:]
    if (
        not v.startswith("/")
        or _CTRL_RE.search(v)
        or posixpath.normpath(v) != v
        or v.startswith("//")
        or any(p in ("", ".", "..") for p in parts if v != "/")
    ):
        raise Failure(path, f"expected an absolute, normalised path, got {v!r}")
    return v


def _file_name(v: str, path: str) -> str:
    if "/" in v or v in (".", "..") or v.startswith("-") or _CTRL_RE.search(v):
        raise Failure(path, f"expected a bare file name not starting with '-', got {v!r}")
    return v


def _url(v: str, path: str) -> str:
    bad = _CTRL_RE.search(v) or " " in v
    try:
        u = urlsplit(v)
        ok = not bad and u.scheme in ("http", "https") and bool(u.hostname)
    except ValueError:
        ok = False
    if not ok:
        raise Failure(path, f"expected an http:// or https:// URL with a host, got {v!r}")
    return v


def _name(v: str | None, path: str) -> str | None:
    if v is not None and not _NAME_RE.fullmatch(v):
        raise Failure(path, f"expected [A-Za-z0-9][A-Za-z0-9._-]*, got {v!r}")
    return v


def _cmd(v: str | None, path: str) -> str | None:
    """Commands are operator-approved free text, but one line: no NUL, CR or LF."""
    if v is not None and any(c in v for c in "\x00\r\n"):
        raise Failure(path, "command must be a single line (no NUL, CR or LF)")
    return v


def parse_pickup(s: str) -> Pickup:
    """Parse the pickup grammar; raises ValueError naming the problem."""
    if s in ("reload", "restart", "never"):
        return Pickup(s, None, None)  # type: ignore[arg-type]
    if s.startswith("graceful:"):
        cmd = s[len("graceful:") :].strip()
        if not cmd:
            raise ValueError("graceful needs a command")
        return Pickup("graceful", cmd, None)
    if s.startswith("drain:"):
        raw = s[len("drain:") :]
        if not (raw.isascii() and raw.isdigit()) or int(raw) < 1:
            raise ValueError(f"drain needs a positive integer number of seconds, got '{raw}'")
        return Pickup("drain", None, int(raw))
    raise ValueError(
        f"unknown pickup '{s}' (expected graceful:<cmd> | reload | restart | drain:<secs> | never)"
    )


def _health(node: Any, path: str) -> Health:
    n = _obj(node, path, ("url",), ("expect",))
    return Health(
        _url(_str(n, "url", path), f"{path}.url"),
        _int(n, "expect", path, 200, lo=100, hi=599),
    )


def _ports(n: dict, path: str) -> tuple[int, ...] | None:
    if "ports" not in n:
        return None
    pp = f"{path}.ports"
    out: list[int] = []
    for i, v in enumerate(_list(n["ports"], pp)):
        if isinstance(v, bool) or not isinstance(v, int):
            raise Failure(pp, f"[{i}]: expected integer, got {_kind(v)}")
        if not 1 <= v <= 65535:
            raise Failure(pp, f"[{i}]: out of range (must be 1-65535), got {v}")
        if v in out:
            raise Failure(pp, f"[{i}]: duplicate port {v}")
        out.append(v)
    return tuple(out)


def _unit(node: Any, path: str) -> Unit:
    n = _obj(node, path, ("name", "pickup"), ("precheck", "health", "ports"))
    name = _unit_name(_str(n, "name", path), f"{path}.name")
    raw = _cmd(_str(n, "pickup", path), f"{path}.pickup")
    try:
        pickup = parse_pickup(raw)
    except ValueError as e:
        raise Failure(f"{path}.pickup", str(e)) from None
    precheck = _cmd(_opt_str(n, "precheck", path), f"{path}.precheck")
    return Unit(name, pickup, precheck, _items(n, "health", path, _health), _ports(n, path))


def _tree(node: Any, path: str) -> Tree:
    n = _obj(node, path, ("path", "kind", "owner", "manifest"), ("units", "enabled"))
    tpath = _abs_path(_str(n, "path", path), f"{path}.path")
    kind = _enum(n, "kind", path, ("pip", "npm"))
    owner = _user(_str(n, "owner", path), f"{path}.owner")
    units = _str_list(n, "units", path)
    for i, u in enumerate(units):
        _unit_name(u, f"{path}.units[{i}]")
    manifest = _file_name(_str(n, "manifest", path), f"{path}.manifest")
    if kind == "npm" and manifest != "package.json":
        raise Failure(
            f"{path}.manifest", f"an npm tree's manifest must be package.json, got {manifest!r}"
        )
    return Tree(tpath, kind, owner, units, manifest, _bool(n, "enabled", path, True))  # type: ignore[arg-type]


def _vhost(node: Any, path: str) -> Vhost:
    n = _obj(node, path, ("name", "health"), ("tree",))
    return Vhost(
        _name(_str(n, "name", path), f"{path}.name"),  # type: ignore[arg-type]
        _url(_str(n, "health", path), f"{path}.health"),
        _opt_str(n, "tree", path),
    )


def _web(node: Any, path: str) -> Web:
    n = _obj(node, path, ("server", "configtest", "reload"), ("vhosts",))
    server = _enum(n, "server", path, ("apache", "nginx"))
    configtest = _cmd(_str(n, "configtest", path), f"{path}.configtest")
    reload = _cmd(_str(n, "reload", path), f"{path}.reload")
    vhosts = _items(n, "vhosts", path, _vhost)
    _unique([(f"{path}.vhosts[{i}].name", v.name) for i, v in enumerate(vhosts)], "vhost name")
    return Web(server, configtest, reload, vhosts)  # type: ignore[arg-type]


def _hypervisor(node: Any, path: str) -> Hypervisor:
    n = _obj(
        node,
        path,
        ("kind", "cluster", "vmid", "node", "guest_type", "pre_risky"),
        ("backup_storage",),
    )
    return Hypervisor(
        _str(n, "kind", path),
        _name(_str(n, "cluster", path), f"{path}.cluster"),  # type: ignore[arg-type]
        _int(n, "vmid", path, lo=1),
        _name(_str(n, "node", path), f"{path}.node"),  # type: ignore[arg-type]
        _enum(n, "guest_type", path, ("qemu", "lxc")),  # type: ignore[arg-type]
        _enum(n, "pre_risky", path, ("snapshot", "backup", "none")),  # type: ignore[arg-type]
        _name(_opt_str(n, "backup_storage", path), f"{path}.backup_storage"),
    )


def _apt(node: Any, path: str) -> Apt:
    n = _obj(node, path, (), ("enabled", "exclude", "origins_off"))
    return Apt(
        _bool(n, "enabled", path, True),
        _str_list(n, "exclude", path),
        _str_list(n, "origins_off", path),
    )


def _window_list(node: dict, key: str, path: str) -> tuple[tuple[str, str], ...]:
    if key not in node:
        return ()
    wpath = f"{path}.{key}"
    out = []
    for i, w in enumerate(_list(node[key], wpath)):
        p = f"{wpath}[{i}]"
        pair = _list(w, p)
        if len(pair) != 2:
            raise Failure(p, f"expected 2 elements [start, end], got {len(pair)}")
        for j, t in enumerate(pair):
            if not isinstance(t, str):
                raise Failure(f"{p}[{j}]", f"expected string, got {_kind(t)}")
            if not _TIME_RE.fullmatch(t):
                raise Failure(f"{p}[{j}]", f"bad time '{t}' (expected HH:MM, 00:00-23:59)")
        if pair[0] == pair[1]:
            raise Failure(p, f"empty window (start == end == {pair[0]})")
        out.append((pair[0], pair[1]))
    return tuple(out)


def _windows(node: Any, path: str) -> Windows:
    n = _obj(node, path, ("tz",), ("deploy", "reboot"))
    deploy = _window_list(n, "deploy", path)
    reboot = _window_list(n, "reboot", path)
    tz = _str(n, "tz", path)
    try:
        ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        raise Failure(f"{path}.tz", f"unknown time zone '{tz}'") from None
    return Windows(deploy, reboot, tz)


def _host(node: Any, path: str) -> Host:
    n = _obj(
        node,
        path,
        ("id", "addr", "ssh_user", "os", "windows"),
        (
            "sudo",
            "approved",
            "paused_until",
            "reboot",
            "reboot_group",
            "hypervisor",
            "apt",
            "trees",
            "units",
            "web",
            "low_risk_during_watch",
        ),
    )
    host_id = _str(n, "id", path)
    if not HOST_ID_RE.fullmatch(host_id):
        raise Failure(f"{path}.id", f"expected [A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}, got {host_id!r}")
    addr = _addr(_str(n, "addr", path), f"{path}.addr")
    ssh_user = _user(_str(n, "ssh_user", path), f"{path}.ssh_user")
    os_ = _str(n, "os", path)
    windows = _windows(n["windows"], f"{path}.windows")
    hyp = (
        _hypervisor(n["hypervisor"], f"{path}.hypervisor")
        if n.get("hypervisor") is not None
        else None
    )
    apt = _apt(n["apt"], f"{path}.apt") if "apt" in n else Apt(True, (), ())
    trees = _items(n, "trees", path, _tree)
    units = _items(n, "units", path, _unit)
    web = _items(n, "web", path, _web)
    _unique([(f"{path}.units[{i}].name", u.name) for i, u in enumerate(units)], "unit name")
    _unique([(f"{path}.trees[{i}].path", t.path) for i, t in enumerate(trees)], "tree path")
    _unique([(f"{path}.web[{i}].server", w.server) for i, w in enumerate(web)], "web server")
    names = {u.name for u in units}
    for i, t in enumerate(trees):
        for j, un in enumerate(t.units):
            if un not in names:
                raise Failure(
                    f"{path}.trees[{i}].units[{j}]",
                    f"unit '{un}' is not defined in this host's units",
                )
    paused_until = _opt_str(n, "paused_until", path)
    if paused_until is not None:
        _timestamp(paused_until, f"{path}.paused_until")
    tree_paths = {t.path for t in trees}
    for i, w in enumerate(web):
        for j, vh in enumerate(w.vhosts):
            if vh.tree is not None and vh.tree not in tree_paths:
                raise Failure(
                    f"{path}.web[{i}].vhosts[{j}].tree",
                    f"tree '{vh.tree}' is not defined in this host's trees",
                )
    return Host(
        id=host_id,
        addr=addr,
        ssh_user=ssh_user,
        sudo=_bool(n, "sudo", path, False),
        os=os_,
        approved=_bool(n, "approved", path, False),
        paused_until=paused_until,
        windows=windows,
        reboot=_enum(n, "reboot", path, ("allowed", "never", "ask"), "ask"),  # type: ignore[arg-type]
        reboot_group=_opt_str(n, "reboot_group", path),
        hypervisor=hyp,
        apt=apt,
        trees=trees,
        units=units,
        web=web,
        low_risk_during_watch=_bool(n, "low_risk_during_watch", path, True),
    )


def _breaker(node: Any, path: str) -> Breaker:
    n = _obj(node, path, (), ("needs_human", "per_h"))
    return Breaker(_int(n, "needs_human", path, 2, lo=1), _int(n, "per_h", path, 24, lo=1))


def _notify(node: Any, path: str) -> dict:
    if not isinstance(node, dict):
        raise Failure(path, f"expected object, got {_kind(node)}")
    return node


def _global(node: Any, path: str) -> Global:
    n = _obj(
        node,
        path,
        (),
        ("min_release_age_h", "breaker", "notify", "snapshot_retention_h", "reboot_parallel"),
    )
    return Global(
        min_release_age_h=_int(n, "min_release_age_h", path, 24, lo=1),
        breaker=_breaker(n["breaker"], f"{path}.breaker") if "breaker" in n else Breaker(2, 24),
        notify=_items(n, "notify", path, _notify),
        snapshot_retention_h=_int(n, "snapshot_retention_h", path, 24, lo=1),
        reboot_parallel=_int(n, "reboot_parallel", path, 1, lo=1, hi=4),
    )


def build_config(data: Any) -> Config:
    path = "$"
    n = _obj(
        data,
        path,
        ("schema", "version", "approved_by", "approved_at", "hosts"),
        ("global",),
    )
    schema = n["schema"]
    if isinstance(schema, bool) or not isinstance(schema, int):
        raise Failure("$.schema", f"expected integer, got {_kind(schema)}")
    if schema != 1:
        raise Failure("$.schema", f"unsupported schema {schema} (this build reads schema 1)")
    version = _int(n, "version", path, lo=1)
    approved_by = _str(n, "approved_by", path)
    approved_at = _timestamp(_str(n, "approved_at", path), "$.approved_at")
    g = _global(n["global"], "$.global") if "global" in n else _global({}, "$.global")
    hosts = _items(n, "hosts", path, _host)
    # ids and addrs are compared case-insensitively (addrs as canonical IPs when they are IPs)
    _unique([(f"$.hosts[{i}].id", h.id.lower()) for i, h in enumerate(hosts)], "host id")
    _unique([(f"$.hosts[{i}].addr", _addr_key(h.addr)) for i, h in enumerate(hosts)], "host addr")
    return Config(schema, version, approved_by, approved_at, g, hosts)
