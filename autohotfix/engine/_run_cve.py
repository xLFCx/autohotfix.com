# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Vulnerable packages in `run` (engine/_run_plan.py; decisions 0064 and 0065).

- `scan`: every installed package against OSV (0064 r1); a read that did not complete is the
  tree's did_not_run why (0064 r5, 0021), never "no vulnerabilities".
- `annotate_package`: a direct package's rows carry `vulns` and say what the target fixes or
  what stays open; with no other row it gets `needs_you` (0065 r1, r2), or `held_upstream`
  when no vulnerability has a fixed release (0081).
- Every vulnerable row carries `unfixed`, the labels with no fixed release (0081).
- `transitive`: a vulnerable pip package the manifest does not name gets a fix row through the
  SAME preview path as a direct row (0065 r3), unless a package hold holds it (0081 r4:
  `held_upstream`, never previewed); every other case, and all of npm (r4), is a row
  a person reads. Only `Vuln.label` (validated by the OSV client) reaches row text.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import replace

from autohotfix.cve import Vuln
from autohotfix.cve.affected import fixes, need, smallest_fix
from autohotfix.cve.osv import Osv, OsvFailed
from autohotfix.engine._run_cve_text import (
    _ids,
    _iso,
    _major,
    _no_release,
    _young,
    fix_text,
    labels,
)
from autohotfix.engine._run_python import installable
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.lanes.protocol import Installed, InventoryFailed
from autohotfix.state import bad_releases, pkg_holds
from autohotfix.state.seen import Key

TreeVulns = dict[str, tuple[Installed, tuple[Vuln, ...]]]  # pip: by name; npm: by lock path


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


OSV_WHY = "vulnerability lookup failed"  # the notify source counts rows by this prefix (0061)
UNREADABLE_WHY = "vulnerability check could not read the tree"


def osv_failed(why: str) -> str:
    """The did_not_run why when OSV itself failed (decision 0064 r5, 0004)."""
    return f"{OSV_WHY}: {why} (decision 0004)"


def unreadable(why: str) -> str:
    """The did_not_run why when the tree's packages could not be listed (decision 0064 r5
    amended, plan 12): the tree's own failure, so it still counts for its host (0021)."""
    return f"{UNREADABLE_WHY}: {why} (decision 0021)"


def scan(osv: Osv | None, lane, runner, tree) -> TreeVulns | str:
    """The tree's vulnerable packages, or the did_not_run why. None (disabled): `{}`, and
    nothing is read or sent (decision 0064 r2)."""
    if osv is None:
        return {}
    try:
        items = lane.installed_all(runner, tree)
    except InventoryFailed as e:
        return unreadable(e.reason)
    except Exception as e:  # noqa: BLE001 - the tree could not be read: not an OSV outage
        return unreadable(_exc(e))
    try:
        found = osv.lookup(lane.osv_ecosystem, [(i.name, i.version) for i in items])
    except OsvFailed as e:
        return osv_failed(e.why)
    except Exception as e:  # noqa: BLE001 - no answer is never "clean" (decision 0021)
        return osv_failed(_exc(e))
    out: TreeVulns = {}
    for i in items:
        vs = found.get((i.name, i.version)) if isinstance(found, dict) else None
        if not isinstance(vs, tuple):
            return osv_failed("the OSV answer does not cover every package")
        if vs:
            out[i.where or i.name] = (i, vs)
    return out


def _split(lane, name: str, installed: str, vulns) -> tuple[str | None, tuple, tuple]:
    """(the version that fixes every fixable vuln, the fixable ones, those with no fix)."""
    top, unfixed = need(vulns, lane.osv_ecosystem, name, installed, lane.scheme)
    gone = {id(v) for v in unfixed}
    return top, tuple(v for v in vulns if id(v) not in gone), unfixed


def _unfixed(lane, name: str, installed: str | None, vulns) -> tuple[str, ...]:
    """The labels of the vulnerabilities with no fixed release (decision 0081); () when the
    installed version does not parse (the row then names them without a split, 0065 r2)."""
    try:
        lane.scheme.parse(installed)
    except (ValueError, TypeError):
        return ()
    return labels(_split(lane, name, installed, vulns)[2])


def _suffix(row: RowPlan, vulns, lane, host_id, tree_path, releases, now, min_age,
            pkg: str | None = None) -> str:  # fmt: skip
    """What the row's why gains (0065 r2): `; fixes <ids>` (`<target> would fix <ids>` on a
    row that installs nothing), or what stays open. `pkg` is the name OSV records when it is
    not the row's (an npm alias copy's real name); the hand command keeps the row's name."""
    name, inst, scheme = pkg or row.name, row.installed, lane.scheme
    try:
        scheme.parse(inst)
    except (ValueError, TypeError):
        return f"; known vulnerability {_ids(vulns)}"
    top, fixable, unfixed = _split(lane, name, inst, vulns)
    parts: list[str] = []
    if fixable:
        ids, eco = _ids(fixable), lane.osv_ecosystem
        installs = row.target is not None and row.status != "wait"
        if installs and fixes(fixable, eco, name, row.target, scheme):
            parts.append(fix_text(row.status, row.target, ids))
        elif releases is None:  # the release list could not be read (decision 0004)
            parts.append(f"{ids} fixed in {top}")
        else:
            got = smallest_fix(inst, releases, scheme, now, min_age, top, fixable, eco, name)
            ripe, young, major = got
            if ripe is not None:
                parts.append(f"{ids} fixed in {ripe}")
            elif young is not None:
                parts.append(_young(ids, young, lane, host_id, tree_path, row.name))
            elif major is not None:
                parts.append(_major(ids, major, lane.kind))
            else:
                parts.append(_no_release(ids, top))
    if unfixed:
        parts.append(f"no fixed release for {_ids(unfixed)}")
    return "".join(f"; {p}" for p in parts)


def annotate(row: RowPlan, vulns, lane, host, tree, releases, now, min_age) -> RowPlan:
    """The row with `vulns` and its why suffix (decision 0065 r1, r2)."""
    s = _suffix(row, vulns, lane, host.id, tree.path, releases, now, min_age)
    gone = _unfixed(lane, row.name, row.installed, vulns)
    return replace(row, vulns=labels(vulns), why=row.why + s, unfixed=gone)


def _mark(plan, n: int, a: int, key, vulns, suffix: Callable[[RowPlan], str],
          unfixed: tuple[str, ...]) -> None:  # fmt: skip
    """Annotate the rows added since (n, a) with `vulns`, `unfixed` (0081) and the suffix. An
    admissible row's why is rewritten by `place()`, so its suffix also goes into
    `plan.notes`, which `_place` appends."""
    labs = labels(vulns)
    for i in range(n, len(plan.rows)):
        r = plan.rows[i]
        plan.rows[i] = replace(r, vulns=labs, why=r.why + suffix(r), unfixed=unfixed)
    for i in range(a, len(plan.admissible)):
        r, disruptive = plan.admissible[i]
        s = suffix(r)
        plan.admissible[i] = (replace(r, vulns=labs, why=r.why + s, unfixed=unfixed), disruptive)
        if s:
            old = plan.notes.get(key)
            plan.notes[key] = s[2:] if old is None else f"{old}{s}"


def _direct(tv: TreeVulns, name: str):
    """The direct package `name`'s vulnerable entry. npm is matched on the lock path, since an
    alias copy carries a direct dependency's real name (0065 r2); pip on the name."""
    for i, vs in tv.values():
        if i.direct and (i.where == f"node_modules/{name}" if i.where else i.name == name):
            return i, vs
    return None


def carried_keys(store_keys: Iterable[Key], host: str, tree: str, direct: set[str]) -> set[Key]:
    """The stored keys of a tree whose vulnerability scan failed, except its direct packages
    (their rows come from the inventory, which was read). A failed scan cannot say which
    transitive packages are still vulnerable, so their queue age is kept (decision 0030)."""
    return {k for k in store_keys if k[0] == host and k[1] == tree and k[2] not in direct}


def carry_failed(plan, store_keys: Iterable[Key], host: str) -> None:
    """Add the stored transitive keys of every tree with a failed scan to `plan.carry_keys`."""
    stored = set(store_keys)
    for tree in plan.cve_failed:
        plan.carry_keys |= carried_keys(stored, host, tree, plan.direct.get(tree, set()))


def annotate_package(ctx, cfg, host, tree, lane, plan, name, tv, n, a, now) -> None:
    """The hook after `_package` (0065 r2): rows added since (n, a) are annotated."""
    hit = _direct(tv, name)
    if hit is None:
        return
    inst, vulns = hit
    key = (host.id, tree.path, name)
    releases = plan.releases.get(key)
    min_age = cfg.global_.min_release_age_h

    def suffix(r: RowPlan) -> str:  # OSV is matched on the real name (an npm alias copy's)
        return _suffix(r, vulns, lane, host.id, tree.path, releases, now, min_age, inst.name)

    if len(plan.rows) > n or len(plan.admissible) > a:
        _mark(plan, n, a, key, vulns, suffix, _unfixed(lane, inst.name, inst.version, vulns))
        return
    alone = RowPlan(host.id, tree.path, name, inst.version, None, "needs_you", "", None)
    _, fixable, unfixed = _split(lane, inst.name, inst.version, vulns)
    why = f"known vulnerability {_ids(vulns)}"
    why += suffix(alone) if fixable else "; no fixed release"
    status: Status = "needs_you" if fixable else "held_upstream"  # 0081: waits on upstream
    plan.rows.append(replace(alone, status=status, why=why, vulns=labels(vulns),
                             unfixed=labels(unfixed)))  # fmt: skip


def transitive(ctx, cfg, host, runner, tree, lane, tv: TreeVulns, direct: set[str], now, plan,
               probes, preview, blocked: str | None = None) -> None:  # fmt: skip
    """Rows for the vulnerable packages the manifest does not name (0065 r3, r4). `blocked`
    is the tree's open needs-human why (decision 0023): its fix rows are needs_human."""
    for inst, vulns in (tv[k] for k in sorted(tv)):
        if inst.direct and inst.name in direct:
            continue  # annotated with its direct row
        if lane.kind == "pip" and not inst.direct and inst.name not in direct:
            _pip(ctx, cfg, host, runner, tree, lane, inst, vulns, now, plan, probes, preview,
                 blocked)  # fmt: skip
        else:
            _person(host, tree, lane, inst, vulns, plan)


def _person(host, tree, lane, inst: Installed, vulns, plan) -> None:
    """npm (0065 r4), or a pip package the two inventory reads disagree on: never automatic.
    An npm package with no fixed release waits on upstream: `held_upstream` (0081)."""
    top, _, unfixed = _split(lane, inst.name, inst.version, vulns)
    why = f"{inst.where} {inst.version} has {_ids(vulns)}; "
    status: Status = "needs_you"
    if lane.kind == "pip":
        why = f"known vulnerability {_ids(vulns)}; inventory reads disagree on the manifest"
    elif top is None:
        why += "no fixed release"
        status = "held_upstream"
    else:
        why += f"fixed in {top}: update the package that requires it"
        why += f"; no fixed release for {_ids(unfixed)}" if unfixed else ""
    plan.rows.append(RowPlan(host.id, tree.path, inst.name, inst.version, None, status,
                             why, None, labels(vulns), labels(unfixed)))  # fmt: skip


def _pip(ctx, cfg, host, runner, tree, lane, inst, vulns, now, plan, probes, preview, blocked):
    name, installed = inst.name, inst.version
    key = (host.id, tree.path, name)
    labs = labels(vulns)
    gone: tuple[str, ...] = ()  # the unfixed labels (0081); set once the version parses

    def add(status: Status, why: str, target=None, when=None) -> None:
        plan.rows.append(RowPlan(host.id, tree.path, name, installed, target, status, why, when,
                                 labs, gone))  # fmt: skip

    try:
        lane.scheme.parse(installed)
    except (ValueError, TypeError):
        add("needs_you", f"known vulnerability {_ids(vulns)}; installed version does not parse")
        return
    top, fixable, unfixed = _split(lane, name, installed, vulns)
    gone = labels(unfixed)
    if top is None:  # decision 0081: waits on upstream, not on a person
        add("held_upstream", f"known vulnerability {_ids(vulns)}; no fixed release")
        return
    tail = f"; no fixed release for {_ids(unfixed)}" if unfixed else ""
    if plan.failed:
        why = "not previewed: an earlier preview on this host changed the target (decision 0015)"
        add("did_not_run", why)
        plan.carry_keys.add(key)
        return
    try:
        releases = ctx.releases[lane.kind](ctx.fetchers[lane.kind], name)
        releases = installable(lane, runner, tree, installed, releases, plan.pythons)  # 0001
    except Exception as e:  # noqa: BLE001 - LookupFailed or worse: no verdict (decision 0004)
        add("did_not_run", f"release lookup failed: {_exc(e)} (decision 0004)")
        plan.carry_keys.add(key)
        return
    min_age, eco, ids = cfg.global_.min_release_age_h, lane.osv_ecosystem, _ids(fixable)
    ripe, young, major = smallest_fix(installed, releases, lane.scheme, now, min_age, top,
                                      fixable, eco, name)  # fmt: skip
    if young is not None:
        why = _young(ids, young, lane, host.id, tree.path, name) + tail
        add("wait", why, young[0], _iso(young[1]))
    elif major is not None:
        add("major", _major(ids, major, lane.kind) + tail, major)
    elif ripe is None:
        add("needs_you", f"known vulnerability {_ids(vulns)}; {_no_release(ids, top)}{tail}")
    else:
        plan.keys.append(key)
        if (h := pkg_holds.held(ctx.pkg_holds, host.id, tree.path, lane.kind, name)) is not None:
            add("held_upstream", f"{pkg_holds.why(h)}; {ripe} would fix {ids}{tail}", ripe)
            return  # decision 0081 r4: never previewed; the warning stays
        if blocked is not None:
            add("needs_human", f"{blocked}; {ripe} would fix {ids}{tail}", ripe)
            return
        if (b := bad_releases.held(ctx.bad_releases, lane.kind, name, str(ripe))) is not None:
            add("held_upstream", f"{bad_releases.why(b)}; {ripe} would fix {ids}{tail}", ripe)
            return  # decision 0082: the bad release is never the fix; the warning stays
        n, a = len(plan.rows), len(plan.admissible)
        preview(ctx, cfg, host, runner, tree, lane, name, installed, ripe, now, plan, probes)
        text = lambda r: f"; {fix_text(r.status, r.target or ripe, ids)}{tail}"
        _mark(plan, n, a, key, vulns, text, gone)
