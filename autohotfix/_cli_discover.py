# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix discover --state S [--cidr C]... [--own-subnets] [--json]` and
`autohotfix discovered list --state S [--json]` (decision 0052).

Exit 0 when the scan ran (even with 0 SSH hosts), 2 when it did not run (too large, no `ip`
or `ssh-keyscan`, unreadable state). A did_not_run scan writes no `discovered` row, only a
`discover_run` ledger row with the reason. The `discover_run` row always carries the planned
address count and the SSH host count, so a scan that reached nobody is visibly a scan that ran.
Only hosts with an SSH banner are printed; every probed address is stored.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from dataclasses import replace
from pathlib import Path

from autohotfix.discover import cidr as _cidr
from autohotfix.discover import scan as _scan
from autohotfix.localrun import LocalRunner, SubprocessRunner
from autohotfix.state import discovered as _disc
from autohotfix.state.check import check_state
from autohotfix.state.store import Store


def _make_localrunner() -> LocalRunner:
    return SubprocessRunner()


def _make_connect():
    return socket.create_connection  # (addr, port), timeout -> checked by probe_one's call shape


def _connect(addr: str, port: int, timeout: float) -> socket.socket:
    return _make_connect()((addr, port), timeout)


def add_parsers(sub, parser_class) -> None:
    d = sub.add_parser("discover", help="scan CIDRs for SSH hosts (decision 0052)")
    d.add_argument("--state", required=True, type=Path)
    d.add_argument("--cidr", action="append", default=[], help="repeatable")
    d.add_argument("--own-subnets", action="store_true", help="also scan the appliance's own")
    d.add_argument("--json", action="store_true")
    g = sub.add_parser("discovered", help="what discover saw")
    gs = g.add_subparsers(dest="action", required=True, parser_class=parser_class)
    ll = gs.add_parser("list")
    ll.add_argument("--state", required=True, type=Path)
    ll.add_argument("--json", action="store_true")


def _view(d: _disc.Discovered) -> dict:
    return {
        "addr": d.addr,
        "os_guess": d.os_guess,
        "supported": d.supported,
        "ssh": d.ssh,
        "keys": [k.sha256 for k in d.host_keys],
        "key_types": [k.type for k in d.host_keys],
        "mac": d.mac,
        "seen_at": d.seen_at,
        "why": d.why,
    }


def _emit(rows: list[_disc.Discovered], as_json: bool) -> None:
    views = [_view(r) for r in rows]
    if as_json:
        sys.stdout.write(json.dumps(views, sort_keys=True) + "\n")
        return
    for v in views:
        sys.stdout.write(
            f"{v['addr']} {v['os_guess']} supported={'yes' if v['supported'] else 'no'} "
            f"keys={','.join(v['keys']) or '-'} mac={v['mac'] or '-'} seen_at={v['seen_at']}\n"
        )


def _fail(msg: str) -> int:
    sys.stderr.write(f"autohotfix: {msg}\n")
    return 2


def run_discover(a: argparse.Namespace) -> int:
    if not a.cidr and not a.own_subnets:
        return _fail("discover needs at least one --cidr or --own-subnets")
    if bad := check_state(a.state):
        return _fail(bad)
    try:
        store = Store(a.state)
    except Exception as e:  # noqa: BLE001
        return _fail(f"{type(e).__name__}: {e}")
    ctx: dict = {"cidrs": list(a.cidr), "own": [], "addresses": None}
    try:
        try:
            code, rows = _scan_and_store(a, store, ctx)
        except Exception as e:  # noqa: BLE001 - no traceback; the scan did not complete
            reason = f"{type(e).__name__}: {e}"[:200]
            try:  # best effort: the ledger itself may be what failed
                store.ledger_append(
                    "discover_run", None, ctx | {"outcome": "did_not_run", "reason": reason}
                )
            except Exception:  # noqa: BLE001, S110 - already failing; the exit code says so
                pass
            return _fail(reason)
    finally:
        store.close()
    # Output comes after the commit and the ok row: a failure here must not add a did_not_run
    # row. A closed pipe (`| head`) is not a failed scan, so it exits 0 quietly.
    try:
        _emit(rows, a.json)
        sys.stdout.flush()  # inside the try: CPython would otherwise fail at interpreter exit
        if code == 0:
            sys.stderr.write(
                f"autohotfix: {ctx['addresses']} addresses, {ctx['ssh_hosts']} with SSH\n"
            )
    except BrokenPipeError:
        # the standard CPython recipe: point stdout at devnull so the exit flush is quiet
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):  # no real descriptor (captured stdout): nothing to flush
            pass
    return code


def _with_why(probe: _scan.Probe, why: str) -> _scan.Probe:
    """A failed key scan is stored in the row's `why` (Minor 8): no keys is then visibly not
    a complete result."""
    return replace(probe, why="; ".join(filter(None, [probe.why, why]))) if why else probe


def _scan_and_store(
    a: argparse.Namespace, store: Store, ctx: dict
) -> tuple[int, list[_disc.Discovered]]:
    lr = _make_localrunner()
    own: list[str] = ctx["own"]
    try:
        if a.own_subnets:
            own.extend(_cidr.own_subnets(lr))
        addrs = _cidr.plan(list(a.cidr), own)
        ctx["addresses"] = len(addrs)
        probes = _scan.probe_all(addrs, _connect)
        keys = {x: _scan.host_keys_why(lr, x) for x in addrs if probes[x].ssh}
        macs = _scan.neighbour_macs(lr)
    except (_scan.DidNotRun, ValueError) as e:  # ScanTooLarge is a ValueError
        store.ledger_append(
            "discover_run", None, ctx | {"outcome": "did_not_run", "reason": str(e)}
        )
        return _fail(f"did_not_run: {e}"), []
    items = [(x, _with_why(probes[x], keys.get(x, ((), ""))[1]), keys.get(x, ((), ""))[0],
              macs.get(x)) for x in addrs]  # fmt: skip
    stored = _disc.upsert_many(store, items)
    ssh_hosts = sum(1 for x in addrs if probes[x].ssh)
    ctx["ssh_hosts"] = ssh_hosts
    rows = [d for d in stored if d.ssh]  # from memory: nothing is read after the ok row
    store.ledger_append("discover_run", None, ctx | {"outcome": "ok"})  # last statement
    return 0, rows


def run(a: argparse.Namespace) -> int:
    return run_discover(a) if a.cmd == "discover" else run_discovered(a)


def run_discovered(a: argparse.Namespace) -> int:
    if bad := check_state(a.state):
        return _fail(bad)
    try:
        store = Store(a.state)
        try:
            rows = _disc.all(store)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001
        return _fail(f"{type(e).__name__}: {e}")
    _emit(rows, a.json)
    return 0
