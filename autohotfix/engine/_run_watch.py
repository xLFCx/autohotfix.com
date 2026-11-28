# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Watch mode in `run` (decision 0058; spec section 12.6): a host imported but not signed off
gets only the changes that need no pickup.

A host is under watch when `approved: false` and `low_risk_during_watch: true` (`under_watch`);
`run` selects it like an approved host (`selected`) and plans it the same way, so the apt
index refresh and the read-only previews still run. `narrow` then runs on the finished plan,
BEFORE the reboot hand-off, the evidence, `place()` and any change (`_run_host._locked`). It
only removes work, never adds any:
- pip/npm: an admissible row stays only when its tree is enabled, has no config units, and
  the host's newest inventory document (at most 7 days old) lists the tree in `importers`
  with no unit. `importers` is stored only when the trees and services sections both passed
  (`inventory/run.py`); a tree the inventory did not list waits as "no recent inventory".
- apt: an admissible row stays only when it is one package of the any-hour batch: not
  disruptive and its name is a package the apt plan itself classed `auto` (ruling C: from
  `plan.apt`, never from the row status, which `place()` rewrites).
- never: stale-library restarts, reboot work and reboots. The host's reboot need is dropped.
Every disallowed row becomes `watch` with why "waits for sign-off: <reason> (decision
0058)". A did_not_run or needs_human row is left as it is: a read that failed is still
did_not_run (0021), and an open needs-human result still asks for its ack (0023).
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta

from autohotfix.config.model import Host
from autohotfix.engine._run_apt import APT
from autohotfix.engine._run_cve_text import keep_vuln_text
from autohotfix.engine._run_plan import HostPlan
from autohotfix.engine._run_reboot_plan import REBOOT
from autohotfix.engine._run_stale import STALE
from autohotfix.engine.schedule import RowPlan
from autohotfix.state.inventory import latest_with_time
from autohotfix.state.store import Store

RECENT = timedelta(days=7)
IMPORTER = "tree has an importing unit"
NO_INVENTORY = "no recent inventory"
NO_SECTIONS = "inventory could not read trees or services"
APT_RISKY = "apt change restarts or needs a net"
STALE_RESTART = "stale-library restart"
REBOOT_WORK = "reboot work"
_KEEP = ("did_not_run", "needs_human")  # never turned into watch (0021, 0023)


def under_watch(h: Host) -> bool:
    return not h.approved and h.low_risk_during_watch


def selected(h: Host) -> bool:
    """The hosts `run` passes over: approved, or under watch (decision 0058 r1)."""
    return h.approved or under_watch(h)


def why(reason: str) -> str:
    return f"waits for sign-off: {reason} (decision 0058)"


def _watch(r: RowPlan, reason: str) -> RowPlan:
    return replace(r, status="watch", why=keep_vuln_text(r, why(reason)), when=None)


def _importers(store: Store, host_id: str, now: datetime) -> dict | str:
    """The newest document's importers, or the reason a pip/npm row waits. Fails closed: a
    document that cannot be read, is older than 7 days or from the future waits."""
    try:
        got = latest_with_time(store, host_id)
    except Exception:  # noqa: BLE001 - cannot read the inventory: nothing is proven
        return NO_INVENTORY
    if got is None:
        return NO_INVENTORY
    at, doc = got
    if not timedelta(0) <= now - at <= RECENT:
        return NO_INVENTORY
    imp = doc.get("importers") if isinstance(doc, dict) else None
    return imp if isinstance(imp, dict) else NO_SECTIONS


def _tree_reason(host: Host, path: str, imp: dict | str) -> str | None:
    """None when a pip/npm row of the tree may run during the watch (0058 r2)."""
    tree = next((t for t in host.trees if t.path == path), None)
    if tree is not None and tree.units:
        return IMPORTER
    if isinstance(imp, str):
        return imp
    if tree is None or not tree.enabled or path not in imp:
        return NO_INVENTORY  # the inventory must positively show the tree with no unit
    units = imp[path]
    if units == []:
        return None
    return IMPORTER if isinstance(units, list) and units else NO_SECTIONS


def _auto_tokens(plan: HostPlan) -> tuple[frozenset[str], frozenset[str]]:
    """(auto, risky) package names as the apt plan classed them."""
    rows = plan.apt.rows if plan.apt is not None else ()
    auto = frozenset(a.up.qualified for a in rows if a.status == "auto")
    risky = frozenset(a.up.qualified for a in rows if a.status == "risky")
    return auto, risky


def _admissible_reason(r: RowPlan, disruptive: bool, host: Host, imp, auto) -> str | None:
    if r.tree == APT:
        ok = not disruptive and r.status == "apply_now" and r.name in auto
        return None if ok else APT_RISKY
    if r.tree == STALE:
        return STALE_RESTART
    if r.tree == REBOOT:
        return REBOOT_WORK
    if disruptive:  # a unitless tree never is (0029); fail closed all the same
        return IMPORTER
    return _tree_reason(host, r.tree, imp)


def _final_reason(r: RowPlan, risky: frozenset[str]) -> str | None:
    if r.status in _KEEP:
        return None
    if r.status == "reboot_work" or r.tree == REBOOT:
        return REBOOT_WORK
    if r.tree == STALE:
        return STALE_RESTART
    if r.tree == APT and r.status == "needs_you" and r.name and set(r.name.split()) <= risky:
        return APT_RISKY
    return None


def rescanned(host: Host, rows: list[RowPlan]) -> list[RowPlan]:
    """The re-scan rows after an apt batch (`_run_os`): on a host under watch a newly stale
    unit is `watch` too, never queued for a later slot."""
    if not under_watch(host):
        return rows
    return [r if (reason := _final_reason(r, frozenset())) is None else _watch(r, reason)
            for r in rows]  # fmt: skip


def narrow(plan: HostPlan, host: Host, store: Store, now: datetime) -> None:
    """Narrow a host's plan to what may run during the watch (decision 0058). Mutates it:
    disallowed admissible rows move to `rows` as `watch`, final rows of stale, reboot and
    risky apt work become `watch`, and the reboot need is dropped. A `watch` row starts no
    0030 waiting clock (r6): its key leaves `plan.keys` and `plan.unseen` stops `_place`
    carrying a stored one forward, so `mark_seen` prunes it."""
    auto, risky = _auto_tokens(plan)
    imp = None
    if any(r.tree not in (APT, STALE, REBOOT) for r, _ in plan.admissible):
        imp = _importers(store, host.id, now)
    keep: list[tuple[RowPlan, bool]] = []
    moved: list[RowPlan] = []
    for r, disruptive in plan.admissible:
        reason = _admissible_reason(r, disruptive, host, imp, auto)
        if reason is None:
            keep.append((r, disruptive))
        else:
            moved.append(_watch(r, reason))
    rows = []
    for r in plan.rows:
        reason = _final_reason(r, risky)
        rows.append(r if reason is None else _watch(r, reason))
    plan.rows = rows + moved
    plan.unseen = {(host.id, r.tree, r.name) for r in plan.rows if r.status == "watch"}
    plan.keys = [k for k in plan.keys if k not in plan.unseen]  # 0058 r6: no clock for watch
    plan.admissible = keep
    plan.reboot_need = None
