# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The one hypervisor Backend interface and its data (decisions 0048, 0051)."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from autohotfix.config.model import Hypervisor

if TYPE_CHECKING:
    from autohotfix.hypervisor.listing import GuestListing

Sleep = Callable[[float], None]
Clock = Callable[[], float]


class HvFailed(Exception):
    """A probe or API call failed: did_not_run when it happens before a write (0021)."""

    def __init__(self, why: str) -> None:
        super().__init__(why)
        self.why = why


class GuestMismatch(HvFailed):
    """The configured id points at a guest that is not the configured one (0048 rule 1)."""


@dataclass(frozen=True)
class Capacity:
    """One storage the net would use. For a backup, need_snapshot holds the bytes needed."""

    where: str
    free: int
    need_snapshot: int
    snapshot_ok: bool
    why: str  # set when snapshot_ok is False; passes through to the operator


@dataclass(frozen=True)
class GuestFacts:
    ref: str
    where: str
    running: bool
    # Any form is fine (case, ':' or '-' separators, bare 12 hex); plan_net normalises both sides.
    macs: frozenset[str]
    capacity: tuple[Capacity, ...]
    backup: Capacity | None
    # Proxmox only (decision 0075 r1): every storage that holds backups, from the storage list
    # guest() already reads. The other backends keep ().
    backup_targets: tuple[Capacity, ...] = ()


@dataclass(frozen=True)
class NetTaken:
    kind: str
    ref: str
    where: str
    incomplete: bool


class NetFailed(Exception):
    """A take failed; `taken` is set when something may have been created (0048 rule 5)."""

    def __init__(self, why: str, taken: NetTaken | None = None) -> None:
        super().__init__(why)
        self.why = why
        self.taken = taken


class Backend(Protocol):
    kind: str
    supports: frozenset[str]

    def guest(self, hv: Hypervisor) -> GuestFacts: ...

    def list_guests(self) -> "tuple[GuestListing, ...]":
        """Every guest the connection shows, read-only (0055). Raises HvFailed."""
        ...

    def intent(
        self, hv: Hypervisor, kind: str, name: str, description: str, guest: GuestFacts
    ) -> NetTaken:
        """The net `take` would create, predicted with NO I/O (from `guest`, the facts just
        re-read): NetTaken(kind, ref, where, incomplete=True), recorded before the take so
        prune can find whatever a take leaves behind. Raises HvFailed on a bad name."""
        ...

    def take(
        self, hv: Hypervisor, kind: str, name: str, description: str, sleep: Sleep, clock: Clock
    ) -> NetTaken: ...

    def delete(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> int:
        """Remove the net; returns how many objects were removed (0: it was not there)."""
        ...

    def revert(self, hv: Hypervisor, payload: dict, sleep: Sleep, clock: Clock) -> None: ...

    def restart_container(self, hv: Hypervisor, sleep: Sleep, clock: Clock) -> None: ...
