# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Builders for the `hypervisors` section and `host.hypervisor` (decisions 0044, 0050).

Imports `_validate` as a module and reads its helpers at call time, so either import order works.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from autohotfix._ids import HOST_ID_RE
from autohotfix.config import _validate as v
from autohotfix.config.model import Host, Hypervisor, HypervisorConn

KINDS = ("proxmox", "vmware", "hyperv")
_GUID_RE = re.compile(r"\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z", re.IGNORECASE)
_FP_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_TOKEN_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,64}![A-Za-z0-9._-]{1,64}\Z")
_VMWARE_USER_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._@\\-]{0,127}\Z")

_CONN_FIELDS = {
    "proxmox": (("url", "token_id", "tls_fingerprint"), ()),
    "vmware": (("url", "user", "tls_fingerprint"), ()),
    "hyperv": (("addr", "ssh_user"), ()),
}
_GUEST_FIELDS = {
    "proxmox": (("vmid", "node", "guest_type"), ("backup_storage",)),
    "vmware": (("vm",), ("backup_storage",)),
    "hyperv": (("vm",), ("backup_storage",)),
}


def _https_origin(value: str, path: str) -> str:
    """https://<host>[:port] only: no path, query, fragment or userinfo (decision 0050)."""
    ok = False
    if not v._CTRL_RE.search(value) and " " not in value:
        try:
            u = urlsplit(value)
            u.port  # noqa: B018  (raises ValueError on a bad port)
            ok = (
                u.scheme == "https"
                and bool(u.hostname)
                and u.path == ""
                and not u.query
                and not u.fragment
                and u.username is None
                and u.password is None
                and "?" not in value
                and "#" not in value
                and "@" not in value
            )
        except ValueError:
            ok = False
    if not ok:
        raise v.Failure(
            path, f"expected https://<host>[:port] with no path or userinfo, got {value!r}"
        )
    return value


def _fingerprint(value: str, path: str) -> bytes:
    hexed = value.replace(":", "")
    if not _FP_RE.fullmatch(hexed):
        raise v.Failure(path, "expected a SHA-256 fingerprint: 64 hex digits (colons allowed)")
    return bytes.fromhex(hexed)


def _guid(value: str, path: str) -> str:
    if not _GUID_RE.fullmatch(value):
        raise v.Failure(path, "expected a UUID/GUID like 0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9")
    return value.lower()


def _conn_id(value: str, path: str) -> str:
    if not HOST_ID_RE.fullmatch(value):
        raise v.Failure(path, f"expected [A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}, got {value!r}")
    return value


def _checked(value: str, rx: re.Pattern, path: str, what: str) -> str:
    if not rx.fullmatch(value):
        raise v.Failure(path, f"expected {what}, got {value!r}")
    return value


def _conn(node: Any, path: str) -> HypervisorConn:
    v._obj(node, path, ("id", "kind"), tuple(k for fs in _CONN_FIELDS.values() for k in fs[0]))
    kind = v._enum(node, "kind", path, KINDS)
    required, optional = _CONN_FIELDS[kind]
    n = v._obj(node, path, ("id", "kind", *required), optional)
    cid = _conn_id(v._str(n, "id", path), f"{path}.id")
    f: dict[str, Any] = {}
    if kind in ("proxmox", "vmware"):
        f["url"] = _https_origin(v._str(n, "url", path), f"{path}.url")
        f["tls_fingerprint"] = _fingerprint(
            v._str(n, "tls_fingerprint", path), f"{path}.tls_fingerprint"
        )
    if kind == "proxmox":
        f["token_id"] = _checked(
            v._str(n, "token_id", path), _TOKEN_ID_RE, f"{path}.token_id", "user@realm!tokenname"
        )
    elif kind == "vmware":
        f["user"] = _checked(
            v._str(n, "user", path), _VMWARE_USER_RE, f"{path}.user", "a login name"
        )
    else:
        f["addr"] = v._addr(v._str(n, "addr", path), f"{path}.addr")
        f["ssh_user"] = v._user(v._str(n, "ssh_user", path), f"{path}.ssh_user")
    return HypervisorConn(cid, kind, **{"url": None, "token_id": None, "user": None, "addr": None,
                                        "ssh_user": None, "tls_fingerprint": None} | f)  # fmt: skip


def connections(data: dict, path: str) -> tuple[HypervisorConn, ...]:
    conns = v._items(data, "hypervisors", path, _conn)
    v._unique([(f"{path}.hypervisors[{i}].id", c.id.lower()) for i, c in enumerate(conns)], "id")
    return conns


def guest(node: Any, path: str) -> Hypervisor:
    """The per-kind guest fields of `host.hypervisor`; the connection is checked later."""
    v._obj(node, path, ("kind", "cluster", "pre_risky"), tuple(
        k for fs in _GUEST_FIELDS.values() for k in fs[0] + fs[1]))  # fmt: skip
    kind = v._enum(node, "kind", path, KINDS)
    required, optional = _GUEST_FIELDS[kind]
    n = v._obj(node, path, ("kind", "cluster", "pre_risky", *required), optional)
    cluster = v._name(v._str(n, "cluster", path), f"{path}.cluster")
    pre = v._enum(n, "pre_risky", path, ("snapshot", "backup", "none"))
    storage = v._name(v._opt_str(n, "backup_storage", path), f"{path}.backup_storage")
    if kind == "proxmox":
        return Hypervisor(
            kind,
            cluster,  # type: ignore[arg-type]
            v._int(n, "vmid", path, lo=1),
            v._name(v._str(n, "node", path), f"{path}.node"),
            v._enum(n, "guest_type", path, ("qemu", "lxc")),
            pre,
            storage,
        )
    vm = _guid(v._str(n, "vm", path), f"{path}.vm")
    return Hypervisor(kind, cluster, None, None, None, pre, storage, vm)  # type: ignore[arg-type]


def check_refs(hosts: tuple[Host, ...], conns: tuple[HypervisorConn, ...]) -> None:
    """Every host's `cluster` names a connection of the same `kind` (decision 0050 rule 3)."""
    by_id = {c.id: c for c in conns}
    for i, h in enumerate(hosts):
        g = h.hypervisor
        if g is None:
            continue
        p = f"$.hosts[{i}].hypervisor"
        c = by_id.get(g.cluster)
        if c is None:
            raise v.Failure(f"{p}.cluster", f"no hypervisors[] entry has id '{g.cluster}'")
        if c.kind != g.kind:
            raise v.Failure(f"{p}.kind", f"'{g.cluster}' is a {c.kind} connection, not {g.kind}")
