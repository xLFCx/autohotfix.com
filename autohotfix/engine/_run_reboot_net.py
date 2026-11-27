# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The safety net and the backend of one reboot turn (`_run_reboot_turn`, decision 0048).

`plan_turn_net` plans the host's net afresh at its turn (`_run_net.net_plan_for`, cached on a
`TurnNet` that `take_and_record` then reads): every reboot and container restart takes it,
unless `pre_risky: none` is set explicitly. No hypervisor block is `needs_you`; a net that
cannot be planned is the plan's own status (needs_you or did_not_run), never a reboot.

`ct_backend` is the backend a container restart calls. With a net it is the one the net plan
built, after it proved the guest; with `pre_risky: none` it is built here and the guest is
proven the same way (configured id, then a shared MAC, 0048 rule 1) before the API acts.
"""

from __future__ import annotations

from dataclasses import dataclass

from autohotfix.config.access import hypervisor_for
from autohotfix.config.model import Config, Host
from autohotfix.engine._run_net import NO_SECRETS, HostNet, net_plan_for
from autohotfix.engine._run_reboot_plan import NO_NET
from autohotfix.engine.schedule import Status
from autohotfix.hypervisor.base import Backend, GuestMismatch, HvFailed
from autohotfix.hypervisor.plan import identity_problem
from autohotfix.hypervisor.secret import SecretProblem


@dataclass
class TurnNet:
    """What `_run_net` reads of a HostPlan: the net plan of this turn, once."""

    net: object | None = None


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def plan_turn_net(ctx, cfg: Config, host: Host, runner, hp: TurnNet, store=None
                  ) -> tuple[Status, str] | None:  # fmt: skip
    """None when the change may start (the net is planned, or pre_risky none); else the row's
    (status, why). `store`: the backup refusal of ruling U. Never raises."""
    hv = host.hypervisor
    if hv is None:
        return "needs_you", NO_NET
    if hv.pre_risky == "none":
        return None
    got = net_plan_for(ctx, cfg, host, runner, hp, store)
    if isinstance(got, tuple):
        return got
    if not got.ok:
        return "needs_you", f"safety net {got.kind}: {got.why} (decision 0048)"
    return None


def ct_backend(ctx, cfg: Config, host: Host, runner, hp: TurnNet) -> Backend | tuple[Status, str]:
    """The backend for `restart_container`, or the row's (status, why). Never raises."""
    if isinstance(hp.net, HostNet):  # the net plan proved the guest; the take re-proves it
        return hp.net.backend
    if ctx.secrets_dir is None:
        return "needs_you", NO_SECRETS
    try:
        found = hypervisor_for(cfg, host.id)
        if found is None:
            return "needs_you", NO_NET
        hv, conn = found
        backend = ctx.net.backend_for(conn, ctx.secrets_dir, ctx.known_hosts)
        macs = ctx.net.macs(runner)
        guest = backend.guest(hv)
    except GuestMismatch as e:  # 0048 rule 1: nothing touches the guest
        return "needs_you", f"{e.why} (decision 0048)"
    except SecretProblem as e:
        return "did_not_run", f"hypervisor {host.hypervisor.cluster}: {e.reason}"
    except HvFailed as e:
        return "did_not_run", f"hypervisor {host.hypervisor.cluster}: {e.why}"
    except Exception as e:  # noqa: BLE001 - a read that did not complete: did_not_run
        return "did_not_run", f"hypervisor: {_exc(e)}"
    if bad := identity_problem(guest, macs, host.id):
        return "needs_you", f"{bad} (decision 0048)"
    return backend
