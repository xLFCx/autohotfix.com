# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Frozen dataclasses for the schema-1 config. Built only by the validating loader."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class Breaker:
    needs_human: int
    per_h: int


@dataclass(frozen=True)
class Ntfy:
    """Decision 0062 r2. No secret field: the token lives in `notify-<name>.secret` (0044)."""

    name: str
    url: str
    topic: str
    auth: bool
    tls_fingerprint: bytes | None  # SHA-256 of the DER certificate (0050 r2)


@dataclass(frozen=True)
class Webhook:
    name: str
    url: str
    auth: bool
    tls_fingerprint: bytes | None


@dataclass(frozen=True)
class Email:
    name: str
    smtp_host: str
    port: int
    tls: Literal["starttls", "tls", "none"]
    user: str | None
    from_: str
    to: tuple[str, ...]


Channel = Ntfy | Webhook | Email


@dataclass(frozen=True)
class Cve:
    enabled: bool
    osv_url: str


@dataclass(frozen=True)
class Global:
    min_release_age_h: int
    breaker: Breaker
    notify: tuple[Channel, ...]
    snapshot_retention_h: int
    reboot_parallel: int
    cve: Cve


@dataclass(frozen=True)
class Windows:
    deploy: tuple[tuple[str, str], ...]
    reboot: tuple[tuple[str, str], ...]
    tz: str


@dataclass(frozen=True)
class Hypervisor:
    kind: str
    cluster: str
    vmid: int | None  # proxmox only
    node: str | None  # proxmox only
    guest_type: Literal["qemu", "lxc"] | None  # proxmox only
    pre_risky: Literal["snapshot", "backup", "none"]
    backup_storage: str | None
    vm: str | None = None  # vmware instanceUuid / hyperv VMId, lowercase; never proxmox


@dataclass(frozen=True)
class HypervisorConn:
    """One `hypervisors[]` entry (decision 0050). Secrets live in files, never here."""

    id: str
    kind: Literal["proxmox", "vmware", "hyperv"]
    url: str | None  # proxmox, vmware
    token_id: str | None  # proxmox
    user: str | None  # vmware
    addr: str | None  # hyperv
    ssh_user: str | None  # hyperv
    tls_fingerprint: bytes | None  # proxmox, vmware: SHA-256 of the DER certificate


@dataclass(frozen=True)
class Apt:
    enabled: bool
    exclude: tuple[str, ...]
    origins_off: tuple[str, ...]


@dataclass(frozen=True)
class Tree:
    path: str
    kind: Literal["pip", "npm"]
    owner: str
    units: tuple[str, ...]
    manifest: str
    enabled: bool


@dataclass(frozen=True)
class Pickup:
    kind: Literal["graceful", "reload", "restart", "drain", "never"]
    cmd: str | None
    secs: int | None


@dataclass(frozen=True)
class Health:
    url: str
    expect: int


@dataclass(frozen=True)
class Unit:
    name: str
    pickup: Pickup
    precheck: str | None
    health: tuple[Health, ...]
    # None: require the pre-change listeners; a tuple: require exactly these; () = no check.
    ports: tuple[int, ...] | None = None


@dataclass(frozen=True)
class Vhost:
    name: str
    health: str
    tree: str | None


@dataclass(frozen=True)
class Web:
    server: Literal["apache", "nginx"]
    configtest: str
    reload: str
    vhosts: tuple[Vhost, ...]


@dataclass(frozen=True)
class Host:
    id: str
    addr: str
    ssh_user: str
    sudo: bool
    os: str
    approved: bool
    paused_until: str | None
    windows: Windows
    reboot: Literal["allowed", "never", "ask"]
    reboot_group: str | None
    hypervisor: Hypervisor | None
    apt: Apt
    trees: tuple[Tree, ...]
    units: tuple[Unit, ...]
    web: tuple[Web, ...]
    low_risk_during_watch: bool


@dataclass(frozen=True)
class Config:
    schema: int
    version: int
    approved_by: str
    approved_at: str
    global_: Global
    hosts: tuple[Host, ...]
    hypervisors: tuple[HypervisorConn, ...] = ()
