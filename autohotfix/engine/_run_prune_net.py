# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The delete half of prune (`_run_prune`, decision 0048 rules 1, 6 and 8).

`remove` takes the nets prune decided to delete and, per net:
- ruling B: rebuilds the Backend from the CURRENT config connection named by the row's `conn`.
  The host must still name that connection, its kind must be the row's `backend` and the
  configured guest id must be the row's `guest`; otherwise nothing is deleted and the net is a
  `needs_you` row "config changed since the net was taken: ...; remove <ref> by hand".
- rule 1: re-proves the guest (the backend finds it by its configured id and at least one MAC
  matches the target's) before any delete. A MAC mismatch is `needs_you`, retried each pass.
- ruling E: a guest that is gone (`GuestMismatch`, from the identity read or the delete) is
  recorded as `safety_net_lost` with the config fingerprint [conn id, node, guest id]; later
  passes carry the `needs_you` row and do not call the backend for that net again while the
  fingerprint is the same (ruling J: a changed fingerprint gets one new attempt, and a later
  `needs_human_ack` of the tag closes the row; both read in `_run_prune`).
- `safety_net_pruned` is written only after `delete` returned (a no-op when already absent).
  Any other failure is `did_not_run`: nothing is recorded and the next pass retries.
"""

from __future__ import annotations

from autohotfix.config.access import hypervisor_for
from autohotfix.config.model import Config, Host
from autohotfix.engine._run_net import NO_SECRETS, _guest
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.hypervisor.base import GuestMismatch, HvFailed
from autohotfix.hypervisor.plan import identity_problem
from autohotfix.hypervisor.secret import SecretProblem
from autohotfix.state.store import Store

PRUNED = "safety_net_pruned"
LOST = "safety_net_lost"
TREE = "safety net"


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def row(host: Host, ref: str, status: Status, why: str) -> RowPlan:
    return RowPlan(host.id, TREE, ref, None, None, status, why, None)


def lost_why(p: dict) -> str:
    return (f"guest {p.get('guest')} not found (deleted, moved, or not visible to the "
            f"configured account); its net {p.get('ref')} cannot be removed by the appliance; "
            f"remove it by hand if it still exists, then close this row with `autohotfix "
            f"needs-human ack --host {p.get('host')} --tag {p.get('tag')}` (decision 0048)")  # fmt: skip


def fingerprint(cfg: Config, host: Host) -> list | None:
    """Ruling J: [conn id, node, guest id] of the host's CURRENT hypervisor config, or None."""
    try:
        found = hypervisor_for(cfg, host.id)
    except LookupError:
        return None
    if found is None:
        return None
    hv, conn = found
    return [conn.id, hv.node, _guest(hv)]


def config_changed(cfg: Config, host: Host, p: dict) -> str | None:
    """Ruling B: why the row's connection or guest no longer matches the config, or None."""
    try:
        found = hypervisor_for(cfg, host.id)
    except LookupError as e:
        return str(e)
    if found is None:
        return "the host has no hypervisor block"
    hv, conn = found
    if conn.id != p.get("conn"):
        return f"the host names connection {conn.id}, the net was taken on {p.get('conn')}"
    if conn.kind != p.get("backend"):
        return f"connection {conn.id} is {conn.kind}, the net was taken on {p.get('backend')}"
    if _guest(hv) != p.get("guest"):
        return f"the configured guest is {_guest(hv)}, the net was taken of {p.get('guest')}"
    return None


class GuestConn:
    """The host's backend and identity (rules 1/8), built at most once per prune pass; also
    the guest re-proof of `autohotfix revert apply` (`_cli_revert`)."""

    def __init__(self, ctx, cfg: Config, host: Host, runner) -> None:
        self.ctx, self.cfg, self.host, self.runner = ctx, cfg, host, runner
        self.got: tuple | None = None

    def get(self):
        """(hv, backend) or (status, why). GuestMismatch is returned as ("lost", why)."""
        if self.got is None:
            self.got = self._build()
        return self.got

    def _build(self):
        ctx, host = self.ctx, self.host
        if ctx.secrets_dir is None:
            return "needs_you", NO_SECRETS
        hv, conn = hypervisor_for(self.cfg, host.id)  # checked by config_changed first
        try:
            backend = ctx.net.backend_for(conn, ctx.secrets_dir, ctx.known_hosts)
            macs = ctx.net.macs(self.runner)
            guest = backend.guest(hv)
        except GuestMismatch as e:
            return "lost", e.why
        except SecretProblem as e:
            return "did_not_run", f"hypervisor {conn.id}: {e.reason}"
        except HvFailed as e:
            return "did_not_run", f"hypervisor {conn.id}: {e.why}"
        except Exception as e:  # noqa: BLE001 - a read that did not complete
            return "did_not_run", f"hypervisor {conn.id}: {_exc(e)}"
        if bad := identity_problem(guest, macs, host.id):  # rule 1: nothing touches the guest
            return "needs_you", bad
        return hv, backend


def _lose(store: Store, cfg: Config, host: Host, p: dict, why: str) -> RowPlan:
    ref = str(p.get("ref"))
    try:
        store.ledger_append(LOST, host.id, {
            "host": host.id, "tag": p.get("tag"), "kind": p.get("kind"), "ref": p.get("ref"),
            "guest": p.get("guest"), "why": why[:300], "fp": fingerprint(cfg, host),
        })  # fmt: skip
    except Exception as e:  # noqa: BLE001 - not recorded: the next pass tries again
        return row(host, ref, "did_not_run", f"{lost_why(p)}; not recorded: {_exc(e)}")
    return row(host, ref, "needs_you", lost_why(p))


def _one(ctx, conn: GuestConn, store: Store, host: Host, p: dict, reason: str) -> RowPlan | None:
    ref = str(p.get("ref"))
    if changed := config_changed(conn.cfg, host, p):
        why = (f"config changed since the net was taken: {changed}; remove {ref} by hand "
               f"(decision 0048)")  # fmt: skip
        return row(host, ref, "needs_you", why)
    got = conn.get()
    if got[0] == "lost":
        return _lose(store, conn.cfg, host, p, got[1])
    if isinstance(got[0], str):
        return row(host, ref, got[0], f"safety net {ref} not removed: {got[1]}")
    hv, backend = got
    try:
        backend.delete(hv, p, ctx.sleep, ctx.clock)
    except GuestMismatch as e:
        return _lose(store, conn.cfg, host, p, e.why)
    except HvFailed as e:
        return row(host, ref, "did_not_run", f"safety net {ref} not removed: {e.why}; retried")
    except Exception as e:  # noqa: BLE001 - not removed: retried next pass
        return row(host, ref, "did_not_run", f"safety net {ref} not removed: {_exc(e)}; retried")
    try:
        store.ledger_append(PRUNED, host.id, {
            "host": host.id, "tag": p.get("tag"), "kind": p.get("kind"), "ref": p.get("ref"),
            "reason": reason,
        })  # fmt: skip
    except Exception as e:  # noqa: BLE001 - removed; the next pass's delete is a no-op
        return row(host, ref, "did_not_run", f"safety net {ref} removed, not recorded: {_exc(e)}")
    return None


def remove(ctx, cfg: Config, host: Host, runner, store: Store, todo) -> list[RowPlan]:
    """Delete each (payload, reason) of `todo`; rows only for nets that were not removed."""
    conn = GuestConn(ctx, cfg, host, runner)
    out = []
    for p, reason in todo:
        if (r := _one(ctx, conn, store, host, p, reason)) is not None:
            out.append(r)
    return out
