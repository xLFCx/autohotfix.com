# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The guest re-proof of `revert apply` (`_cli_revert`; decision 0048 rules 1 and 8, ruling K).

First the backend, rebuilt from the CURRENT connection, must find the guest by its configured
id: any failure (GuestMismatch, HvFailed, SecretProblem, anything else) refuses, whatever
the flags say. Then the target's MACs are read over SSH. A target that does not answer
(TargetUnreachable, also when `target_macs` wraps it, or a runner that cannot be built)
refuses naming `--target-unreachable`, unless that flag is given: then the revert goes ahead
with `target_check: "skipped-unreachable"`. Any other read failure refuses. MACs that answer
but share none with the guest ALWAYS refuse. Prune's own re-proof (`GuestConn`) is separate.
"""

from __future__ import annotations

import argparse

from autohotfix.config.access import hypervisor_for
from autohotfix.config.model import Config, Host
from autohotfix.hypervisor.base import GuestMismatch, HvFailed
from autohotfix.hypervisor.plan import identity_problem
from autohotfix.hypervisor.secret import SecretProblem
from autohotfix.target.keys import key_for
from autohotfix.target.runner import TargetUnreachable


class Refused(Exception):
    """A refusal before the revert call: exit 2, nothing written."""


def _guest(a: argparse.Namespace, cfg: Config, host: Host, net):
    """(hv, backend, guest facts) from the CURRENT connection; any failure refuses."""
    hv, conn = hypervisor_for(cfg, host.id)  # config_changed passed: it is the row's conn
    try:
        backend = net.backend_for(conn, a.secrets_dir, a.known_hosts)
        return hv, backend, backend.guest(hv)
    except GuestMismatch as e:
        why = e.why
    except SecretProblem as e:
        why = f"hypervisor {conn.id}: {e.reason}"
    except HvFailed as e:
        why = f"hypervisor {conn.id}: {e.why}"
    except Exception as e:  # noqa: BLE001 - its text may carry a secret: type only
        why = f"hypervisor {conn.id}: {type(e).__name__}"
    raise Refused(f"guest identity not re-proven, nothing reverted: {why} (decision 0048)")


def _unreachable(host: Host, why: str, flag: bool) -> str:
    if flag:
        return "skipped-unreachable"
    raise Refused(f"cannot reach host {host.id} over SSH: {why}; nothing reverted. To revert "
                  "a host that does not answer, add --target-unreachable")  # fmt: skip


def reprove(a: argparse.Namespace, cfg: Config, host: Host, net, make_runner):
    """(hv, backend, target_check) once the guest is re-proven (ruling K), else Refused."""
    hv, backend, guest = _guest(a, cfg, host, net)
    try:
        runner = make_runner(host, key_for(host, a.key, a.keys_dir), a.known_hosts)
    except TargetUnreachable as e:  # e.g. no key for the host: nothing was sent
        return hv, backend, _unreachable(host, e.stderr[:200], a.target_unreachable)
    except Exception as e:  # noqa: BLE001 - no runner: the target cannot be asked
        return hv, backend, _unreachable(host, type(e).__name__, a.target_unreachable)
    try:
        macs = net.macs(runner)
    except TargetUnreachable as e:
        return hv, backend, _unreachable(host, str(e)[:200], a.target_unreachable)
    except HvFailed as e:
        if isinstance(e.__cause__, TargetUnreachable):  # target_macs wraps it
            return hv, backend, _unreachable(host, e.why, a.target_unreachable)
        raise Refused(
            f"cannot read the MACs of host {host.id}: {e.why}; nothing reverted"
        ) from None
    except Exception as e:  # noqa: BLE001
        raise Refused(f"cannot read the MACs of host {host.id}: {type(e).__name__}; "
                      "nothing reverted") from None  # fmt: skip
    if bad := identity_problem(guest, macs, host.id):  # answered but differs: always refused
        raise Refused(f"guest identity not re-proven, nothing reverted: {bad} (decision 0048)")
    return hv, backend, "macs-matched"
