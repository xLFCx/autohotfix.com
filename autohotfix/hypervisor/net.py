# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Take a safety net through any backend, after a fresh re-check (decisions 0048, 0051)."""

import hashlib
from collections.abc import Callable
from datetime import UTC, datetime

from autohotfix.config.model import Hypervisor
from autohotfix.hypervisor.base import Backend, Clock, HvFailed, NetFailed, NetTaken, Sleep
from autohotfix.hypervisor.plan import NetPlan, plan_net
from autohotfix.lanes._common import TAG_RE


def snapshot_name(tag: str, now: datetime) -> str:
    """`autohotfix-%Y%m%d-%H%M-<h8>` in UTC; h8 = first 8 hex of sha256(tag)."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("snapshot_name needs a timezone-aware datetime")
    h8 = hashlib.sha256(tag.encode("utf-8")).hexdigest()[:8]
    return f"autohotfix-{now.astimezone(UTC):%Y%m%d-%H%M}-{h8}"


def take_net(
    backend: Backend,
    hv: Hypervisor,
    plan: NetPlan,
    tag: str,
    now: datetime,
    target_macs: frozenset[str],
    sleep: Sleep,
    clock: Clock,
    *,
    host_id: str,
    on_intent: Callable[[NetTaken], None] | None = None,
) -> NetTaken | None:
    """Re-read the guest, re-plan (identity + space), then take. None when the plan is none.
    `on_intent` gets the backend's predicted net (`Backend.intent`, no I/O) after the checks
    pass and immediately before the take; if it (or intent) raises, nothing is taken and the
    failure is NetFailed(why, None)."""
    if plan.kind == "none":
        return None
    if not isinstance(tag, str) or not TAG_RE.fullmatch(tag):
        raise NetFailed(f"refusing run tag {tag!r}: not a valid autohotfix tag", None)
    try:
        name = snapshot_name(tag, now)
        guest = backend.guest(hv)
    except ValueError as e:
        raise NetFailed(str(e), None) from None
    except HvFailed as e:
        raise NetFailed(str(e), None) from None
    fresh = plan_net(hv, backend.supports, guest, target_macs, host_id=host_id)
    if fresh.kind != plan.kind:
        raise NetFailed(f"net plan changed since planning: {plan.kind} -> {fresh.kind}", None)
    if not fresh.ok:
        raise NetFailed(fresh.why, None)
    description = f"autohotfix {tag}"
    if on_intent is not None:
        try:
            on_intent(backend.intent(hv, plan.kind, name, description, guest))
        except Exception as e:  # noqa: BLE001 - nothing was taken
            why = getattr(e, "why", None) or f"{type(e).__name__}: {e}"
            raise NetFailed(f"net intent not recorded: {why}"[:300], None) from None
    return backend.take(hv, plan.kind, name, description, sleep, clock)
