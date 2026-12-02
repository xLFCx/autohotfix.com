# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix inventory` (decisions 0054, 0055): read hosts, write proposals, never config.

Covers every host in the live config and every host that exists only in an open
``hosts[<id>]`` proposal (built with the loader's own host builder, decision 0042). Each
host's key is ``<keys-dir>/host-<id>.key``, or ``--key F`` for every host (the same group as
run and lane, decision 0053 r5). Hypervisor secrets come from
``--secrets-dir``; a connection that cannot be built is a note on every host, never a stop.

Prints per host its outcome, the proposal ids and the notes (``--json``: one JSON list). Exit
0 when every host ran, 2 when any host was did_not_run or on a usage or state error. Never a
traceback, and never a secret: notes carry reasons, not values (decision 0044).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from autohotfix._cli_args import add_key_args
from autohotfix.config.load import ConfigError
from autohotfix.config.model import Host
from autohotfix.config.write import load_live
from autohotfix.hypervisor.base import Backend
from autohotfix.hypervisor.factory import backend_for
from autohotfix.inventory import batch
from autohotfix.inventory.run import InventoryResult
from autohotfix.state.check import check_state
from autohotfix.state.store import Store
from autohotfix.target.keys import key_for
from autohotfix.target.runner import Runner, SshRunner, TargetUnreachable


def add_parsers(sub, parser_class) -> None:
    p = sub.add_parser("inventory", help="read hosts and propose config (decision 0054)")
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--config-dir", required=True, type=Path)
    add_key_args(p)  # --key | --keys-dir, as run and lane (decision 0053 r5)
    p.add_argument("--known-hosts", required=True, type=Path)
    p.add_argument("--secrets-dir", type=Path, default=None)
    p.add_argument("--host", action="append", default=[], metavar="ID")
    p.add_argument("--json", action="store_true")


def _make_runner(host: Host, key: Path, known_hosts: Path) -> Runner:
    return SshRunner(host, key, known_hosts)


def _make_backend(conn, secrets_dir: Path, known_hosts: Path) -> Backend:
    return backend_for(conn, secrets_dir, known_hosts)


class _NoKey:
    """A host whose key is missing: every call is unreachable, nothing is sent."""

    def __init__(self, err: TargetUnreachable) -> None:
        self._err = err

    def run(self, argv, **kw):
        raise self._err


def _runner(host: Host, a) -> Runner:
    """The host's runner, or ``_NoKey`` when its key is missing (did_not_run, nothing sent)."""
    try:
        return _make_runner(host, key_for(host, a.key, a.keys_dir), a.known_hosts)
    except TargetUnreachable as e:
        return _NoKey(e)


def _print(results: list[tuple[str, InventoryResult]], as_json: bool) -> None:
    if as_json:
        rows = [{"host": h, "outcome": r.outcome, "proposals": r.proposal_ids, "notes": r.notes}
                for h, r in results]  # fmt: skip
        sys.stdout.write(json.dumps(rows, sort_keys=True) + "\n")
        return
    for h, r in results:
        ids = ",".join(map(str, r.proposal_ids)) or "-"
        sys.stdout.write(f"{h} {r.outcome} proposals: {ids}\n")
        for n in r.notes:
            sys.stdout.write(f"  {n}\n")


def _run(store: Store, a) -> int:
    try:
        _, cfg = load_live(a.config_dir)
    except ConfigError as e:
        sys.stderr.write(f"autohotfix: config: {e}\n")
        return 2
    targets = batch.targets(store, cfg)
    known = {t[0] for t in targets}
    unknown = [h for h in a.host if h not in known]
    if unknown:
        sys.stderr.write(f"autohotfix: unknown host(s): {', '.join(sorted(unknown))}\n")
        return 2
    if a.host:
        targets = [t for t in targets if t[0] in a.host]
    backends, errors = (
        batch.backends(cfg, a.secrets_dir, a.known_hosts, _make_backend) if targets else ({}, {})
    )
    results, _ = batch.run_hosts(store, cfg, targets, lambda h: _runner(h, a), backends, errors)
    _print(results, a.json)
    return 2 if any(r.outcome != "passed" for _, r in results) else 0


def run(a: argparse.Namespace) -> int:
    if bad := check_state(a.state, a.config_dir):
        sys.stderr.write(f"autohotfix: {bad}\n")
        return 2
    try:
        store = Store(a.state)
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"autohotfix: {type(e).__name__}: {e}\n")
        return 2
    try:
        return _run(store, a)
    except OSError as e:
        sys.stderr.write(f"autohotfix: {type(e).__name__}: {e.strerror}\n")
        return 2
    finally:
        store.close()
