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
one net per change tag; `take_net` re-reads the guest and re-checks identity and space, then
takes. The `safety_net` row {host, tag, kind, ref, where, backend, conn, guest, incomplete} is
written right after the take and BEFORE `change_started`. A failed take raises `WriteRefused`
(nothing is sent: did_not_run, refused_before_write, 0024/0047); when something may have been
created it is recorded first with `incomplete: true`, so prune removes it.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace

from autohotfix.apt.apply import WriteRefused
from autohotfix.config.access import hypervisor_for
from autohotfix.config.model import Config, Host, Hypervisor, HypervisorConn
from autohotfix.engine.schedule import Status
from autohotfix.hypervisor.base import Backend, GuestMismatch, HvFailed, NetFailed, NetTaken
from autohotfix.hypervisor.factory import backend_for
from autohotfix.hypervisor.identity import target_macs
from autohotfix.hypervisor.net import take_net
from autohotfix.hypervisor.plan import NetPlan, plan_net
from autohotfix.hypervisor.secret import SecretProblem
from autohotfix.state.store import Store

SAFETY_NET = "safety_net"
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


def net_plan_for(ctx, cfg: Config, host: Host, runner, hp) -> NetPlan | tuple[Status, str]:
    """The host's net plan, or (status, why) when it cannot be planned. Computed once per
    host pass and cached on `hp.net` (the HostPlan). Never raises."""
    if hp.net is None:
        try:
            hp.net = _plan(ctx, cfg, host, runner)
        except Exception as e:  # noqa: BLE001 - a read that did not complete: did_not_run
            hp.net = ("did_not_run", f"safety net plan failed: {_exc(e)}")
    got = hp.net
    return got.plan if isinstance(got, HostNet) else got


def _guest(hv: Hypervisor) -> str:
    return str(hv.vmid) if hv.vmid is not None else str(hv.vm)


def _record(store: Store, host: Host, net: HostNet, tag: str, taken: NetTaken) -> None:
    store.ledger_append(SAFETY_NET, host.id, {
        "host": host.id, "tag": tag, "kind": taken.kind, "ref": taken.ref,
        "where": taken.where, "backend": net.conn.kind, "conn": net.conn.id,
        "guest": _guest(net.hv), "incomplete": taken.incomplete,
    })  # fmt: skip


def _record_incomplete(store: Store, host: Host, net: HostNet, tag: str, taken, why: str):
    try:
        _record(store, host, net, tag, replace(taken, incomplete=True))
    except Exception as e:  # noqa: BLE001 - still refused; say what is left behind
        why += f"; {taken.kind} {taken.ref} on {taken.where} may exist and was not recorded: "
        why += f"{_exc(e)}; delete it by hand"
    raise WriteRefused(why)


def take_and_record(ctx, store: Store, host: Host, hp, tag: str) -> None:
    """Take the host's net for change `tag` and write its `safety_net` row; raises
    WriteRefused when the change must not start. A host with pre_risky none takes nothing."""
    hv = host.hypervisor
    if hv is None or hv.pre_risky == "none":
        return
    net = hp.net
    if not isinstance(net, HostNet) or not net.plan.ok or net.plan.kind != hv.pre_risky:
        raise WriteRefused("no safety net was planned for this change (decision 0048)")
    kind = net.plan.kind
    try:
        dup = any(r.kind == SAFETY_NET and r.payload.get("tag") == tag
                  for r in store.ledger(host.id))  # fmt: skip
    except Exception as e:  # noqa: BLE001 - cannot prove there is none: do not take another
        raise WriteRefused(f"cannot read the ledger for an earlier net: {_exc(e)}") from None
    if dup:
        raise WriteRefused(f"change {tag} already has a safety net (decision 0048)")
    try:
        taken = ctx.net.take(net.backend, net.hv, net.plan, tag, ctx.now(), net.macs,
                             ctx.sleep, ctx.clock, host_id=host.id)  # fmt: skip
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
    except Exception as e:  # noqa: BLE001 - an unrecorded net is never pruned: refuse
        raise WriteRefused(f"safety net {kind} {taken.ref} on {taken.where} taken but not "
                           f"recorded: {_exc(e)}; delete it by hand") from None  # fmt: skip
