# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Scan and store, shared by `autohotfix discover` and the board (decisions 0052, 0076 r6).

``run_scan`` plans, probes, key-scans and stores, and writes the ``discover_run`` ledger row
itself: ``ok`` as its last statement, ``did_not_run`` when the scan could not run. It reaches
the scan and store helpers as attributes of their modules at call time, so a test that patches
``_cli_discover._scan.probe_all`` patches this path too.

``keep_going()`` is asked before the scan and before each ``ssh-keyscan``. False before the
scan: did_not_run, nothing stored. False later: the probes are kept, every SSH host whose key
scan was skipped gets ``SKIPPED_WHY`` in its ``why`` and the outcome stays ``ok``, with
``skipped`` in the context. The CLI passes no ``keep_going``, so its rows never carry
``skipped``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace

from autohotfix.discover import cidr as _cidr
from autohotfix.discover import scan as _scan
from autohotfix.localrun import LocalRunner
from autohotfix.state import discovered as _disc
from autohotfix.state.store import Store

SKIPPED_WHY = "key scan not run: the board stopped or hit its 10-minute limit; scan again"
STOPPED_BEFORE = "stopped before the scan"


def _with_why(probe: _scan.Probe, why: str) -> _scan.Probe:
    """A failed key scan is stored in the row's `why` (Minor 8): no keys is then visibly not
    a complete result."""
    return replace(probe, why="; ".join(filter(None, [probe.why, why]))) if why else probe


def _did_not_run(store: Store, ctx: dict, reason: str) -> None:
    store.ledger_append("discover_run", None, ctx | {"outcome": "did_not_run", "reason": reason})


def new_ctx(cidrs: list[str]) -> dict:
    """The ``discover_run`` context before anything ran (key order is the ledger's)."""
    return {"cidrs": list(cidrs), "own": [], "addresses": None}


def record_failure(store: Store, ctx: dict, e: BaseException) -> None:
    """Best effort did_not_run row for an unexpected error: the ledger may be what failed."""
    try:
        _did_not_run(store, ctx, f"{type(e).__name__}: {e}"[:200])
    except Exception:  # noqa: BLE001, S110 - already failing; the caller reports it
        pass


def run_scan(
    store: Store,
    cidrs: list[str],
    own_subnets: bool,
    lr: LocalRunner,
    connect: Callable,
    keep_going: Callable[[], bool] = lambda: True,
) -> tuple[int, dict, list[_disc.Discovered]]:
    """``(0, ctx, ssh_rows)`` when the scan ran, ``(2, ctx, [])`` when it did not.

    ``ctx`` is the ``discover_run`` payload without ``outcome``: ``cidrs``, ``own``,
    ``addresses``, then ``ssh_hosts`` and (only when > 0) ``skipped`` after a scan that ran.
    On code 2 ``ctx["reason"]`` is the row's reason, added after the row was written, so the
    caller can word its own message.

    An unexpected exception writes a best-effort did_not_run row with
    ``"<Type>: <message>"[:200]`` as the reason, then propagates: a caller must not write a
    second row.
    """
    ctx = new_ctx(cidrs)
    try:
        return _scan_and_store(store, ctx, own_subnets, lr, connect, keep_going)
    except Exception as e:
        record_failure(store, ctx, e)
        raise


def _scan_and_store(store, ctx, own_subnets, lr, connect, keep_going):
    if not keep_going():
        _did_not_run(store, ctx, STOPPED_BEFORE)
        ctx["reason"] = STOPPED_BEFORE
        return 2, ctx, []
    own: list[str] = ctx["own"]
    skipped = 0
    try:
        if own_subnets:
            own.extend(_cidr.own_subnets(lr))
        addrs = _cidr.plan(list(ctx["cidrs"]), own)
        ctx["addresses"] = len(addrs)
        probes = _scan.probe_all(addrs, connect)
        keys: dict = {}
        for x in addrs:
            if not probes[x].ssh:
                continue
            if keep_going():
                keys[x] = _scan.host_keys_why(lr, x)
            else:
                keys[x] = ((), SKIPPED_WHY)
                skipped += 1
        macs = _scan.neighbour_macs(lr)
    except (_scan.DidNotRun, ValueError) as e:  # ScanTooLarge is a ValueError
        _did_not_run(store, ctx, str(e))
        ctx["reason"] = str(e)
        return 2, ctx, []
    items = [(x, _with_why(probes[x], keys.get(x, ((), ""))[1]), keys.get(x, ((), ""))[0],
              macs.get(x)) for x in addrs]  # fmt: skip
    stored = _disc.upsert_many(store, items)
    ctx["ssh_hosts"] = sum(1 for x in addrs if probes[x].ssh)
    if skipped:
        ctx["skipped"] = skipped
    rows = [d for d in stored if d.ssh]  # from memory: nothing is read after the ok row
    store.ledger_append("discover_run", None, ctx | {"outcome": "ok"})  # last statement
    return 0, ctx, rows
