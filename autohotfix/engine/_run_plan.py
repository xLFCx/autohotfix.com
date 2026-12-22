# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One host's rows for `run` (engine/run.py), read-only: inventory, release lists and the
target pick, a lane preview per row, and the disruptive classification (decision 0029).

A row is (host, tree, package). Only rows whose preview reaches `apply` are admissible to
the planner (`schedule.place`); every other row gets its final status and why here
(decision 0039). A package under a package hold (`ctx.pkg_holds`, decision 0081 r4) is never
previewed: its row is `held_upstream` with the hold's why and the target it would install.
Nothing here writes to the target or the ledger: a preview proven to have changed the target
is reported in `HostPlan.failed` with its payload as evidence.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from autohotfix.apt.mode import AptMode
from autohotfix.apt.preview import AptPlan
from autohotfix.config.access import units_for
from autohotfix.config.model import Config, Host, Tree
from autohotfix.engine import _run_cve, _run_progress
from autohotfix.engine._prewrite import DISRUPTIVE
from autohotfix.engine._run_python import installable
from autohotfix.engine.decide import Row, Waivers
from autohotfix.engine.payload import payload
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.lanes.protocol import InventoryFailed, Lane
from autohotfix.lanes.result import LaneResult
from autohotfix.pickup.probe import ProbeFailed, UnitState
from autohotfix.pickup.run import PickupRefused, plan_pickup
from autohotfix.state import bad_releases, pkg_holds
from autohotfix.state.seen import Key
from autohotfix.target.runner import Runner
from autohotfix.versions.pick import pick_target


@dataclass
class HostPlan:
    rows: list[RowPlan] = field(default_factory=list)  # final status already
    admissible: list[tuple[RowPlan, bool]] = field(default_factory=list)  # (row, disruptive)
    keys: list[Key] = field(default_factory=list)  # candidates seen this run
    carry_trees: set[str] = field(default_factory=set)  # inventory failed: keep their keys
    carry_keys: set[Key] = field(default_factory=set)  # lookup failed: keep the key
    unseen: set[Key] = field(default_factory=set)  # shown as watch: no clock (0058 r6)
    trees: dict[str, tuple[Tree, Lane]] = field(default_factory=dict)
    notes: dict[Key, str] = field(default_factory=dict)  # "newer <v> eligible at <t>"
    failed: list[str] = field(default_factory=list)  # a preview changed the target
    evidence: list[tuple[str, dict]] = field(default_factory=list)  # (kind, payload)
    apt: AptPlan | None = None  # set by engine/_run_apt.py when apt was planned
    apt_mode: AptMode | None = None  # who installs (0080 r1); also set when the plan failed (R30)
    apt_vulns: dict | None = None  # _run_apt_cve: {unoffered, unfixed}; None: not checked
    stale: object | None = None  # engine/_run_stale.py StaleSeen: what the plan scan saw
    net: object | None = None  # engine/_run_net.py: the host's net plan, once per pass
    reboot_need: object | None = None  # engine/_run_reboot_plan.py RebootNeed, or None
    releases: dict[Key, object] = field(default_factory=dict)  # read by _run_cve (0065)
    read: set[str] = field(default_factory=set)  # trees fully planned: inventory + scan done
    cve_failed: set[str] = field(default_factory=set)  # trees whose OSV scan failed (0030)
    direct: dict[str, set[str]] = field(default_factory=dict)  # tree -> direct names
    pythons: dict[str, object] = field(default_factory=dict)  # pip tree -> its Python (0001)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _row(host: str, tree: str, name: str, inst, target, status: Status, why: str, when=None):
    return RowPlan(host, tree, name, inst, target, status, why, when)


def plan_host(
    ctx,
    cfg: Config,
    host: Host,
    runner: Runner,
    blocked: dict[str, str],
    now: datetime,
) -> HostPlan:
    """``blocked`` maps a tree path to why its rows are needs_human (decision 0023)."""
    plan = HostPlan()
    probes: dict[str, UnitState | str] = {}
    for tree in host.trees:
        if not tree.enabled:
            continue
        if ctx.pkg_holds is None or ctx.bad_releases is None:  # 0021: never "nothing held"
            why = pkg_holds.NOT_READ if ctx.pkg_holds is None else bad_releases.NOT_READ
            plan.rows.append(_row(host.id, tree.path, "", None, None, "did_not_run", why))
            plan.carry_trees.add(tree.path)
            continue
        lane = ctx.lanes.get(tree.kind)
        if lane is None:
            plan.rows.append(_row(host.id, tree.path, "", None, None, "did_not_run",
                                  f"no lane for tree kind {tree.kind!r}"))  # fmt: skip
            continue
        if plan.failed:
            why = "not read: an earlier preview on this host changed the target (decision 0015)"
            plan.rows.append(_row(host.id, tree.path, "", None, None, "did_not_run", why))
            plan.carry_trees.add(tree.path)
            continue
        plan.trees[tree.path] = (tree, lane)
        _run_progress.note(ctx, host.id, tree.kind)  # decision 0081 r1
        try:
            inv = lane.direct_installed(runner, tree)
        except InventoryFailed as e:
            inv, why = None, f"inventory failed: {e.reason}"
        except Exception as e:  # noqa: BLE001 - a read that did not complete is did_not_run
            inv, why = None, f"inventory failed: {_exc(e)}"
        if inv is None:
            plan.rows.append(_row(host.id, tree.path, "", None, None, "did_not_run", why))
            plan.carry_trees.add(tree.path)
            continue
        tv = _run_cve.scan(ctx.osv, lane, runner, tree)  # decision 0064
        if isinstance(tv, str):  # 0064 r5: one did_not_run tree row; the updates still plan
            plan.rows.append(_row(host.id, tree.path, "", None, None, "did_not_run", tv))
            plan.cve_failed.add(tree.path)
            plan.direct[tree.path] = set(inv)
            tv = {}
        elif ctx.osv is not None:  # 0081 r5, 0021: inventory AND a vulnerability scan that ran
            plan.read.add(tree.path)  # with CVE checks off nothing re-checked an open alert
        for name in sorted(inv):
            n, a = len(plan.rows), len(plan.admissible)
            _package(ctx, cfg, host, runner, tree, lane, name, inv[name], blocked, now, plan,
                     probes)  # fmt: skip
            _run_cve.annotate_package(ctx, cfg, host, tree, lane, plan, name, tv, n, a, now)
        _run_cve.transitive(ctx, cfg, host, runner, tree, lane, tv, set(inv), now, plan, probes,
                            _preview, blocked.get(tree.path))  # fmt: skip
    return plan


def _package(ctx, cfg, host, runner, tree, lane, name, installed, blocked, now, plan, probes):
    key = (host.id, tree.path, name)
    add = plan.rows.append
    if plan.failed:
        why = "not previewed: an earlier preview on this host changed the target (decision 0015)"
        add(_row(host.id, tree.path, name, installed, None, "did_not_run", why))
        plan.carry_keys.add(key)
        return
    min_age = cfg.global_.min_release_age_h
    try:
        lane.scheme.parse(installed)
    except (ValueError, TypeError) as e:
        why = f"installed version {installed!r} does not parse: {e}"
        add(_row(host.id, tree.path, name, installed, None, "refused", why))
        return
    try:
        releases = ctx.releases[lane.kind](ctx.fetchers[lane.kind], name)
        releases = installable(lane, runner, tree, installed, releases, plan.pythons)  # 0001
    except Exception as e:  # noqa: BLE001 - LookupFailed or worse: no verdict (decision 0004)
        add(_row(host.id, tree.path, name, installed, None, "did_not_run",
                 f"release lookup failed: {_exc(e)} (decision 0004)"))  # fmt: skip
        plan.carry_keys.add(key)
        return
    plan.releases[key] = releases
    pick = pick_target(installed, releases, lane.scheme, now, min_age)
    if pick.major is not None:
        why = (
            f"major {pick.major} is never automatic; run `autohotfix lane {lane.kind} "
            "--allow-major --by … --reason …` (decision 0007)"
        )
        add(_row(host.id, tree.path, name, installed, pick.major, "major", why))
    if pick.target is None:
        if pick.newer_waiting is not None:
            v, at = pick.newer_waiting
            why = f"newer {v} is younger than {min_age} h; eligible at {_iso(at)} (decision 0002)"
            add(_row(host.id, tree.path, name, installed, v, "wait", why, _iso(at)))
        return  # up to date (or only a major, reported above): no row
    plan.keys.append(key)
    if pick.newer_waiting is not None:
        v, at = pick.newer_waiting
        plan.notes[key] = f"newer {v} eligible at {_iso(at)}"
    if (h := pkg_holds.held(ctx.pkg_holds, host.id, tree.path, lane.kind, name)) is not None:
        add(_row(host.id, tree.path, name, installed, pick.target, "held_upstream",
                 pkg_holds.why(h)))  # fmt: skip  # 0081 r4: dropped before the preview
        return
    if tree.path in blocked:  # the tree that rolled back keeps its needs-human row (0082)
        add(_row(host.id, tree.path, name, installed, pick.target, "needs_human",
                 blocked[tree.path]))  # fmt: skip
        return
    if (b := bad_releases.held(ctx.bad_releases, lane.kind, name, str(pick.target))) is not None:
        add(_row(host.id, tree.path, name, installed, pick.target, "held_upstream",
                 bad_releases.why(b)))  # fmt: skip  # 0082: a newer release is not held
        return
    _preview(ctx, cfg, host, runner, tree, lane, name, installed, pick.target, now, plan, probes)


def _preview(ctx, cfg, host, runner, tree, lane, name, installed, target, now, plan, probes):
    def row(status: Status, why: str, when=None) -> RowPlan:
        return _row(host.id, tree.path, name, installed, target, status, why, when)

    min_age = cfg.global_.min_release_age_h
    lrow = Row(host.id, tree.path, ((name, target),))
    fetcher = ctx.fetchers[lane.kind]
    try:
        res: LaneResult = lane.preview(runner, tree, lrow, fetcher, now, min_age, Waivers())
    except Exception as e:  # noqa: BLE001 - a preview never writes; no verdict
        plan.rows.append(row("did_not_run", f"preview raised: {_exc(e)}"))
        return
    d = res.decision
    if res.outcome == "failed":  # decision 0015: the preview changed the target
        why = "the preview changed the target (decision 0015); this host stops for this run"
        plan.rows.append(row("refused", why))
        plan.failed.append(f"{host.id} {tree.path} {name}: {why}")
        evidence = payload(res) | {"mode": "preview", "tree": tree.path}
        plan.evidence.append((f"lane_{lane.kind}_plan", evidence))
        return
    if d is None or d.verdict == "did_not_run":
        why = d.reason if d is not None else _first_failed(res)
        plan.rows.append(row("did_not_run", f"preview did not run: {why}"))
    elif d.verdict == "wait":
        when = _iso(d.eligible_at) if d.eligible_at is not None else None
        plan.rows.append(row("wait", d.reason, when))
    elif d.verdict == "held_upstream":  # decision 0081: waits on upstream, not on a person
        plan.rows.append(row("held_upstream", d.reason))
    elif d.verdict in ("refuse", "hold"):
        plan.rows.append(row("refused", d.reason))
    elif res.outcome != "passed":
        plan.rows.append(row("did_not_run", f"preview did not pass: {_first_failed(res)}"))
    elif pulled := pkg_holds.pulled_in(ctx.pkg_holds, host.id, tree.path, lane.kind,
                                       lane.changed_names(d)):  # fmt: skip
        plan.rows.append(row("held_upstream", pulled))  # 0081 r4: never admissible
    elif pulled := bad_releases.pulled_in(ctx.bad_releases, lane.kind, d.changes):
        plan.rows.append(row("held_upstream", pulled))  # 0082: never admissible
    else:
        cls = _disruptive(ctx, cfg, host, runner, tree, lane.changed_names(d), probes)
        if isinstance(cls, tuple):
            plan.rows.append(row(*cls))
        else:
            plan.admissible.append((row("apply_now", d.reason), cls))


def _first_failed(res: LaneResult) -> str:
    bad = next((s for s in res.steps if not s.ok), None)
    return f"{bad.name}: {bad.detail}" if bad is not None else "no verdict"


def _disruptive(
    ctx, cfg, host, runner, tree, changed: frozenset[str], probes: dict
) -> bool | tuple[Status, str]:
    """True when any unit of the tree would be restarted or drained (decision 0029), or the
    (status, why) of a row that cannot be classified. Probes are cached per unit."""
    probe: Callable = ctx.probe
    disruptive = False
    for u in units_for(cfg, host.id, tree.path):
        st = probes.get(u.name)
        if st is None:
            try:
                st = probe(runner, u.name)
            except ProbeFailed as e:
                st = f"unit {u.name}: could not probe: {e.reason}"
            except Exception as e:  # noqa: BLE001
                st = f"unit {u.name}: could not probe: {_exc(e)}"
            probes[u.name] = st
        if isinstance(st, str):
            return "did_not_run", st
        if st.load != "loaded":
            return "refused", f"unit {u.name} not found on host (LoadState={st.load})"
        try:
            p = plan_pickup(u, st, changed)
        except PickupRefused as e:
            return "refused", f"unit {e.unit}: {e.reason}"
        disruptive = disruptive or p.action in DISRUPTIVE
    return disruptive
