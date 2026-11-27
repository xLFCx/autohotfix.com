# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The safety net of a risky apt change in `run` (decisions 0048, 0051).

Planning (`net_plan_for`, from `_run_apt._risky`): once per host pass the connection's Backend
is built (`hypervisor.factory`), the target's MACs and the guest's facts are read and the net
is planned (`plan_net`); the result is cached on the host's `HostPlan.net`. Without
`--secrets-dir` the risky rows are needs_you. A secret file that must not be used, or a
hypervisor or target that does not answer, makes them did_not_run (never the whole host); a
guest that is not the configured one, or a net that cannot be taken, is needs_you.

The take (`take_and_record`, the risky change's `on_write_start`, `_run_apt_change`): at most
one net per change tag (a `safety_net` or `safety_net_intent` row for host+tag refuses);
`take_net` re-reads the guest and re-checks identity, space and kind. Right before the take
the `safety_net_intent` row records the net the backend predicts (`Backend.intent`, no I/O;
incomplete: true), so a net whose own row is never written is still found by prune (the only
reader of intent rows). After the take the `safety_net` row {host, tag, kind, ref, where,
backend, conn, guest, incomplete} is written, BEFORE `change_started`. A failed take raises
`WriteRefused` (nothing is sent: did_not_run, refused_before_write, 0024/0047); when
something may have been created it is recorded with `incomplete: true` first.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import NoReturn

from autohotfix.apt.apply import WriteRefused
from autohotfix.config.access import hypervisor_for
from autohotfix.config.model import Config, Host, Hypervisor, HypervisorConn
from autohotfix.engine._run_net_block import backup_refusal
from autohotfix.engine.schedule import Status
from autohotfix.hypervisor.base import Backend, GuestMismatch, HvFailed, NetFailed, NetTaken
from autohotfix.hypervisor.factory import backend_for
from autohotfix.hypervisor.identity import target_macs
from autohotfix.hypervisor.net import take_net
from autohotfix.hypervisor.plan import NetPlan, plan_net
from autohotfix.hypervisor.secret import SecretProblem
from autohotfix.state.store import Store

SAFETY_NET = "safety_net"
SAFETY_NET_INTENT = "safety_net_intent"  # read by prune only
PRUNED = f"prune removes it from its {SAFETY_NET_INTENT} row"
NO_SECRETS = "hypervisor credentials not configured: run with --secrets-dir"


@dataclass(frozen=True)
class NetFns:
    """The hypervisor functions `run` calls (`RunCtx.net`); tests inject fakes."""

    backend_for: Callable[..., Backend] = backend_for
    macs: Callable[..., frozenset[str]] = target_macs
    plan: Callable[..., NetPlan] = plan_net
    take: Callable[..., NetTaken | None] = take_net


@dataclass(frozen=True)
class HostNet:
    """What one host pass planned: everything the take needs again."""

    hv: Hypervisor
    conn: HypervisorConn
    backend: Backend
    macs: frozenset[str]
    plan: NetPlan


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _plan(ctx, cfg: Config, host: Host, runner) -> HostNet | tuple[Status, str]:
    if ctx.secrets_dir is None:
        return "needs_you", NO_SECRETS
    try:
        found = hypervisor_for(cfg, host.id)
    except LookupError as e:
        return "did_not_run", f"hypervisor: {e}"
    if found is None:
        return "did_not_run", "hypervisor: the host has no hypervisor block"
    hv, conn = found
    try:
        backend = ctx.net.backend_for(conn, ctx.secrets_dir, ctx.known_hosts)
    except SecretProblem as e:
        return "did_not_run", f"hypervisor {conn.id}: {e.reason}"
    except HvFailed as e:
        return "did_not_run", f"hypervisor {conn.id}: {e.why}"
    try:
        macs = ctx.net.macs(runner)
        guest = backend.guest(hv)
    except GuestMismatch as e:  # 0048 rule 1: nothing touches the guest
        return "needs_you", f"{e.why} (decision 0048)"
    except HvFailed as e:
        return "did_not_run", f"hypervisor {conn.id}: {e.why}"
    plan = ctx.net.plan(hv, backend.supports, guest, macs, host_id=host.id)
    return HostNet(hv, conn, backend, macs, plan)


def net_plan_for(ctx, cfg: Config, host: Host, runner, hp, store: Store | None = None
                 ) -> NetPlan | tuple[Status, str]:  # fmt: skip
    """The host's net plan, or (status, why) when it cannot be planned. Computed once per
    host pass and cached on `hp.net` (the HostPlan). With `store`, a backup plan is refused
    while the host's last backup was not found again (ruling U). Never raises."""
    if hp.net is None:
        try:
            hp.net = _plan(ctx, cfg, host, runner)
        except Exception as e:  # noqa: BLE001 - a read that did not complete: did_not_run
            hp.net = ("did_not_run", f"safety net plan failed: {_exc(e)}")
    got = hp.net
    if not isinstance(got, HostNet):
        return got
    if got.plan.kind == "backup" and store is not None and (bad := backup_refusal(store, host.id)):
        return bad
    return got.plan


def _guest(hv: Hypervisor) -> str:
    return str(hv.vmid) if hv.vmid is not None else str(hv.vm)


def _record(store: Store, host: Host, net: HostNet, tag: str, taken: NetTaken,
            kind: str = SAFETY_NET) -> None:  # fmt: skip
    store.ledger_append(kind, host.id, {
        "host": host.id, "tag": tag, "kind": taken.kind, "ref": taken.ref,
        "where": taken.where, "backend": net.conn.kind, "conn": net.conn.id,
        "guest": _guest(net.hv), "incomplete": taken.incomplete,
    })  # fmt: skip


def _record_incomplete(store: Store, host: Host, net: HostNet, tag: str, taken,
                       why: str) -> NoReturn:  # fmt: skip
    """Record `taken` with incomplete: true, then refuse (always raises WriteRefused)."""
    try:
        _record(store, host, net, tag, replace(taken, incomplete=True))
    except Exception as e:  # noqa: BLE001 - still refused; the intent row covers it
        why += f"; its safety_net row was not recorded ({_exc(e)}): {PRUNED}"
    raise WriteRefused(why)


def _has_net(store: Store, host: Host, tag: str) -> bool:
    try:
        return any(r.kind in (SAFETY_NET, SAFETY_NET_INTENT) and r.payload.get("tag") == tag
                   for r in store.ledger(host.id))  # fmt: skip
    except Exception as e:  # noqa: BLE001 - cannot prove there is none: do not take another
        raise WriteRefused(f"cannot read the ledger for an earlier net: {_exc(e)}") from None


def take_and_record(ctx, store: Store, host: Host, hp, tag: str) -> NetTaken | None:
    """Take the host's net for change `tag`: the `safety_net_intent` row (the predicted net,
    incomplete) right before the take, then the `safety_net` row; raises WriteRefused when the
    change must not start. Returns the recorded net (the reboot change names its ref in the
    revert command, ruling O); None when the host takes none (pre_risky none)."""
    hv = host.hypervisor
    if hv is None or hv.pre_risky == "none":
        return None
    net = hp.net
    if not isinstance(net, HostNet) or not net.plan.ok or net.plan.kind != hv.pre_risky:
        raise WriteRefused("no safety net was planned for this change (decision 0048)")
    kind = net.plan.kind
    if _has_net(store, host, tag):  # ruling D: at most one net (or intent) per change tag
        raise WriteRefused(f"change {tag} already has a safety net (decision 0048)")
    if kind == "backup" and (bad := backup_refusal(store, host.id)):  # ruling U
        raise WriteRefused(bad[1])
    now = ctx.now()  # one time for the snapshot name, the intent and the take

    def on_intent(predicted: NetTaken) -> None:
        try:
            _record(store, host, net, tag, replace(predicted, incomplete=True), SAFETY_NET_INTENT)
        except Exception as e:  # noqa: BLE001 - take_net takes nothing when this raises
            raise WriteRefused(f"{SAFETY_NET_INTENT} row not recorded: {_exc(e)}") from None

    try:
        taken = ctx.net.take(net.backend, net.hv, net.plan, tag, now, net.macs, ctx.sleep,
                             ctx.clock, host_id=host.id, on_intent=on_intent)  # fmt: skip
    except NetFailed as e:
        why = f"safety net {kind} not taken: {e.why} (decision 0048)"
        if e.taken is not None:
            _record_incomplete(store, host, net, tag, e.taken, why)
        raise WriteRefused(why) from None
    except Exception as e:  # noqa: BLE001 - nothing is sent to the target
        raise WriteRefused(f"safety net {kind} not taken: {_exc(e)} (decision 0048)") from None
    if taken is None:
        raise WriteRefused(f"safety net {kind} not taken: the take returned nothing")
    if taken.incomplete:
        _record_incomplete(store, host, net, tag, taken, f"safety net {kind} is incomplete")
    try:
        _record(store, host, net, tag, taken)
    except Exception as e:  # noqa: BLE001 - refused; the intent row lets prune remove it
        raise WriteRefused(f"safety net {kind} {taken.ref} on {taken.where} taken but not "
                           f"recorded ({_exc(e)}): {PRUNED}") from None  # fmt: skip
    return taken
