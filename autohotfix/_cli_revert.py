# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`revert show` and `revert apply`: roll a guest back to a safety-net snapshot the appliance
recorded, run by a person only (decisions 0027, 0048 rules 7-8). Nothing in `engine/` calls
this module or any backend `revert`.

A snapshot is selectable only as a `safety_net` row (never a `safety_net_intent` row) of that
host and that exact ref, with kind "snapshot" and `incomplete` false, and with no
`safety_net_pruned` or `safety_net_lost` row for that ref. A backup net is refused "restore
<ref> from Proxmox"; anything else "not a recorded snapshot of <host>". Ruling B: the
backend is rebuilt from the CURRENT config connection the row's `conn` names; a connection
that is gone, of another kind than the row's `backend`, or a configured guest id other than
the row's `guest` refuses "config changed since the snapshot: ...".

`show` is read-only (no lock, no backend call, no ledger row): {host, snapshot, backend,
taken_at, loses}, where taken_at is the safety_net row's `at`.

`apply` needs `--confirm` equal to the snapshot name, and `--by` / `--reason`. In order:
1. take the host lock (decision 0032);
2. re-read the ledger and re-check that the snapshot is selectable (and ruling B);
3. re-prove the guest (ruling K): the backend from the current connection finds the guest by
   its configured id (any failure refuses, whatever the flags); THEN the target's MACs are
   read over SSH and must share one with the guest (a mismatch always refuses). A target that
   does not answer over SSH refuses unless `--target-unreachable` is given (a broken host is
   the main reason to revert); the row then says `target_check: "skipped-unreachable"`,
   else "macs-matched". A `snapshot_revert` row for the host written after this command
   started (a concurrent apply) refuses;
4. write the `host_hold` row "revert to snapshot <name> attempted; verify, then `hold release`"
   FIRST, so a crash mid-revert leaves the host held; when it cannot be written, refuse;
5. call `backend.revert`;
6. write `snapshot_revert` {host, snapshot, backend, by, reason, ok, target_check}.
Exit 2 for every refusal before step 5 (no hold, no row is written), 1 for a failure once
the call was sent (the hold stays; `ok` false), 0 on success. Never a traceback. Errors that
are not HvFailed / SecretProblem / ConfigError print only their type: their text may carry a
secret.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from contextlib import ExitStack
from pathlib import Path

from autohotfix._cli_args import add_key_args, one_line
from autohotfix._cli_controls import host_id
from autohotfix._cli_revert_proof import Refused, reprove
from autohotfix.config import ConfigError, load_live
from autohotfix.config.model import Config, Host
from autohotfix.engine._run_net import SAFETY_NET, NetFns
from autohotfix.engine._run_prune_net import LOST, PRUNED, config_changed
from autohotfix.engine.record import record_hold
from autohotfix.hypervisor.base import HvFailed
from autohotfix.state.lock import LockTimeout, host_lock
from autohotfix.state.store import Store
from autohotfix.target.runner import Runner, SshRunner

REVERT = "snapshot_revert"
_NET = NetFns()
_LOCK_TIMEOUT_S = 60.0


def _sleep(s: float) -> None:
    time.sleep(s)


def _clock() -> float:
    return time.monotonic()


def _make_runner(host: Host, key: Path, known_hosts: Path) -> Runner:
    return SshRunner(host, key, known_hosts)


def add_revert_parser(sub, parser_class) -> None:
    r = sub.add_parser("revert", help="revert a guest to a recorded snapshot (decision 0027)")
    rsub = r.add_subparsers(dest="action", required=True, parser_class=parser_class)
    for name in ("show", "apply"):
        p = rsub.add_parser(name)
        p.add_argument("--state", required=True, type=Path)
        p.add_argument("--config-dir", required=True, type=Path)
        p.add_argument("--host", required=True, type=host_id)
        p.add_argument("--snapshot", required=True, type=one_line)
        if name == "apply":
            p.add_argument("--secrets-dir", required=True, type=Path)
            p.add_argument("--known-hosts", required=True, type=Path)
            add_key_args(p)  # --key | --keys-dir (decision 0053 r5)
            p.add_argument("--confirm", required=True, help="the snapshot name, exactly")
            p.add_argument("--by", required=True, type=one_line, help="who (0011)")
            p.add_argument("--reason", required=True, type=one_line, help="why (0011)")
            p.add_argument("--target-unreachable", action="store_true",
                           help="revert although the host does not answer over SSH")  # fmt: skip


def _select(store: Store, cfg: Config, host: Host, ref: str) -> tuple[dict, str]:
    """(the safety_net payload, its `at`) of a revertable snapshot, or raise Refused."""
    nets: list[tuple[dict, str]] = []
    gone: set = set()
    for r in store.ledger(host.id):
        p = r.payload if isinstance(r.payload, dict) else {}
        if p.get("ref") != ref:
            continue
        if r.kind == SAFETY_NET and p.get("host") == host.id:
            nets.append((p, r.at))
        elif r.kind in (PRUNED, LOST):
            gone.add(r.kind)
    if any(p.get("kind") == "backup" for p, _ in nets):
        raise Refused(f"{ref} is a backup net: restore {ref} from Proxmox (decision 0048)")
    why = None
    if not nets:
        why = "no safety_net row names it"
    elif len(nets) > 1:
        why = "more than one safety_net row names it"
    elif gone:
        why = "it was pruned" if PRUNED in gone else "its guest was not found (safety_net_lost)"
    elif nets[0][0].get("kind") != "snapshot" or nets[0][0].get("incomplete") is not False:
        why = "its safety_net row is not a complete snapshot"
    if why is not None:
        raise Refused(f"{ref} is not a recorded snapshot of {host.id}: {why} (decision 0027)")
    p, at = nets[0]
    if changed := config_changed(cfg, host, p):
        raise Refused(f"config changed since the snapshot: {changed} (decision 0048)")
    return p, at


def _host(cfg: Config, hid: str) -> Host:
    host = next((h for h in cfg.hosts if h.id == hid), None)
    if host is None:
        raise Refused(f"unknown host {hid!r}")
    return host


def _read(a: argparse.Namespace) -> tuple[Config, Host, dict, str]:
    cfg = load_live(a.config_dir)[1]
    host = _host(cfg, a.host)
    store = Store(a.state)
    try:
        p, at = _select(store, cfg, host, a.snapshot)
    finally:
        store.close()
    return cfg, host, p, at


def _show(a: argparse.Namespace) -> tuple[int, dict]:
    _, host, p, at = _read(a)
    return 0, {"host": host.id, "snapshot": a.snapshot, "backend": p.get("backend"),
               "taken_at": at, "loses": f"everything written on {host.id} since {at}"}  # fmt: skip


def _last_id(state: Path, hid: str) -> int:
    store = Store(state)
    try:
        rows = store.ledger(hid)
    finally:
        store.close()
    return rows[-1].id if rows else 0


def _apply(a: argparse.Namespace, start: int) -> tuple[int, dict | str]:
    """Steps 2-6 of the module docstring; the caller holds the host lock (step 1). `start`
    is the host's last ledger id when this command started."""
    cfg, host, p, at = _read(a)
    store = Store(a.state)
    try:
        later = [r for r in store.ledger(host.id) if r.kind == REVERT and r.id > start]
    finally:
        store.close()
    if later:
        raise Refused(f"another revert of {host.id} was recorded at {later[0].at} while this "
                      "one waited: check the host first (decision 0027)")  # fmt: skip
    hv, backend, check = reprove(a, cfg, host, _NET, _make_runner)
    why = f"revert to snapshot {a.snapshot} attempted; verify, then `hold release`"
    hold = {"host": host.id, "tag": p.get("tag"), "reason": why, "by": a.by}
    via = getattr(a, "via", None)  # the board's Revert button (launch review B8); CLI: none
    if via is not None:
        hold["via"] = via
    if not record_hold(lambda: Store(a.state), host.id, hold, _sleep):
        raise Refused("the host hold could not be recorded: nothing reverted (decision 0027)")
    error = None
    a.sent = True  # from here on a failure is exit 1, never 2
    try:
        backend.revert(hv, p, _sleep, _clock)
    except Exception as e:  # noqa: BLE001 - the call was sent: failed, the hold stays
        error = (e.why if isinstance(e, HvFailed) else type(e).__name__)[:300]  # no secrets
    row = {"host": host.id, "snapshot": a.snapshot, "backend": p.get("backend"), "by": a.by,
           "reason": a.reason, "ok": error is None, "target_check": check}  # fmt: skip
    if via is not None:
        row["via"] = via
    code = 0 if error is None else 1
    try:
        store = Store(a.state)
        try:
            store.ledger_append(REVERT, host.id, row if error is None else row | {"why": error})
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - reverted (or tried): the hold still holds
        if via is None:  # the board logs the action and its outcome only (0069 r6)
            sys.stderr.write(f"autohotfix: {REVERT} row not recorded: {type(e).__name__}\n")
        code = 1
    if error is not None and via is None:
        sys.stderr.write(f"autohotfix: revert to {a.snapshot} failed: {error}; host held\n")
    return code, row | {"hold": why, "loses": f"everything written on {host.id} since {at}"}


def _locked(a: argparse.Namespace) -> tuple[int, dict | str]:
    if a.confirm != a.snapshot:
        raise Refused(f"--confirm must be the snapshot name {a.snapshot!r} exactly")
    start = _last_id(a.state, a.host)  # a revert recorded after this refuses (step 2)
    with ExitStack() as stack:
        try:
            stack.enter_context(host_lock(a.state, a.host, timeout_s=_LOCK_TIMEOUT_S,
                                          sleep=_sleep, clock=_clock))  # fmt: skip
        except LockTimeout:
            raise Refused(f"host lock busy: another writer is running on {a.host} "
                          "(decision 0032)") from None  # fmt: skip
        except (OSError, ValueError) as e:  # cannot take the lock: do not write
            raise Refused(f"host lock: {type(e).__name__}: {e}") from None
        return _apply(a, start)


def run_revert(a: argparse.Namespace, check_state) -> int:
    """`check_state` is cli._check_state: the same bootstrapped-DB gate `lane` uses."""
    if bad := check_state(a.state, a.config_dir):
        sys.stderr.write(f"autohotfix: {bad}\n")
        return 2
    try:
        code, out = _show(a) if a.action == "show" else _locked(a)
    except Refused as e:
        sys.stderr.write(f"autohotfix: {e}\n")
        return 2
    except ConfigError as e:
        sys.stderr.write(f"autohotfix: config: {e}\n")
        return 2
    except Exception as e:  # noqa: BLE001 - never a traceback; its text may carry a secret
        sys.stderr.write(f"autohotfix: {type(e).__name__} (details withheld)\n")
        return 1 if getattr(a, "sent", False) else 2  # before the call nothing was written
    try:
        sys.stdout.write(json.dumps(out, sort_keys=True, default=str) + "\n")
        sys.stdout.flush()
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"autohotfix: cannot write the result: {type(e).__name__}: {e}\n")
        return code or (1 if a.action == "apply" else 2)
    return code
