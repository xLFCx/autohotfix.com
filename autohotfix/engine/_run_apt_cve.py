# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt packages against OSV (decision 0064 amended: r1, r2, r5, r7; decision 0080 r5).

`check` runs in `_run_apt.plan_into` after a COMPLETED apt plan, in both modes, only when the
pass has an OSV client (`global.cve.enabled`, decision 0064 r2); otherwise it reads, sends and
adds nothing. It asks its OWN client, `ctx.osv_apt` (ruling R24), so a failed apt lookup
never fails the pip and npm checks of the same pass. It reads the OS release (`AptFns.os`, `inventory.probes.os_facts`) and the
installed source packages (`AptFns.sources`, `apt.sources.installed_sources`), and asks OSV once
per distinct (source, source version) in the release's ecosystem: only `{ecosystem, name,
version}` leaves the appliance. Per source package with advisories (r7, anti-flood):

- a fix is pending: some binary of the source has an apt row whose target version is at or
  above the fix. Those rows carry the ids in `vulns`, and their why gains ` (fixes <ids>)` at
  the END (the label `label_rows` adds later stays first; the fixed watch / overdue strings
  stay intact). An admissible row's why is rewritten by `place()`, so its `fixes <ids>` goes
  into `plan.notes`, which `_run_host._place` appends (`final_note` turns it into `<target>
  would fix <ids>` on a row that does not install, 0065 r2), as for pip and npm;
- a fix exists and nothing pending reaches it: ONE `needs_you` row `(host, "apt", <source>)`
  per source, why `vulnerability <ids> fixed in <ver>, not offered by this host's apt
  sources` (no label: it is no update row, `label_rows` skips `PREFIX`), and an `unoffered`
  entry for the host's `apt_outcome` (`notify._apt_source.apt_unoffered`);
- no known fix: no row and no alert, only counted per binary (`unfixed` in `apt_outcome`).

Kernel-ABI binaries are not in the source listing (`apt.sources.KERNEL_ABI_RE`, rulings R22, R27). A
kept-back or phased row carries apt's candidate as its target (ruling R23), so a fix it
reaches is pending, not unoffered.

A read that did not complete is ONE did_not_run row `(host, "apt", "")` (0021): the OS release
or the source listing could not be read (`_run_cve.unreadable`), or OSV failed
(`_run_cve.osv_failed`, 0064 r5, counted by the `vulnerability_lookup` alert). An OS release
OSV has no data for is one `refused` row saying so (no check). In every one of these cases the
update rows are still planned, `plan.apt_vulns` stays None, and the outcome has no
`unoffered`: the alert is held back, never read as "no vulnerabilities".
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace

from autohotfix.apt.probe import AptProbeFailed
from autohotfix.apt.sources import ecosystem
from autohotfix.cve import Vuln
from autohotfix.cve.affected import fix_for
from autohotfix.cve.osv import OsvFailed
from autohotfix.engine._run_cve import osv_failed, unreadable
from autohotfix.engine._run_cve_text import _ids, labels
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.versions.scheme import DPKG

APT = "apt"  # engine._run_apt.APT (that module imports this one)
PREFIX = "vulnerability "  # the unoffered why; `label_rows` gives such a row no label
UNOFFERED = "vulnerability {ids} fixed in {ver}, not offered by this host's apt sources"
MAX_IDS = 5  # ruling R25: the unoffered why names at most this many ids
UNSUPPORTED = "vulnerability check not done: OSV has no Debian or Ubuntu data for {os}"

_Loc = tuple[str, int]  # ("rows" | "admissible", index into that list of the HostPlan)


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _capped(vulns: tuple[Vuln, ...]) -> str:
    """The ids for the unoffered why: at most MAX_IDS, then ` and <n> more` (R25)."""
    labs = labels(vulns)
    more = len(labs) - MAX_IDS
    return ", ".join(labs[:MAX_IDS]) + (f" and {more} more" if more > 0 else "")


def _host_row(host: str, status: Status, why: str) -> RowPlan:
    return RowPlan(host, APT, "", None, None, status, why, None)


def _read(ctx, host: str, runner):
    """(ecosystem, sources, OSV answer), or the host row that says why there is no check."""
    try:
        facts = ctx.apt.os(runner)
        if not facts.ok:
            return _host_row(host, "did_not_run", unreadable(facts.why))
        os_name = facts.data.os
    except Exception as e:  # noqa: BLE001 - the release could not be read: no check (0021)
        return _host_row(host, "did_not_run", unreadable(_exc(e)))
    eco = ecosystem(os_name)
    if eco is None:
        return _host_row(host, "refused", UNSUPPORTED.format(os=os_name)[:300])
    try:
        srcs = ctx.apt.sources(runner)
    except AptProbeFailed as e:
        return _host_row(host, "did_not_run", unreadable(e.reason))
    except Exception as e:  # noqa: BLE001
        return _host_row(host, "did_not_run", unreadable(_exc(e)))
    try:
        found = ctx.osv_apt.lookup(eco, sorted(srcs))
    except OsvFailed as e:
        return _host_row(host, "did_not_run", osv_failed(e.why))
    except Exception as e:  # noqa: BLE001 - no answer is never "clean" (0021)
        return _host_row(host, "did_not_run", osv_failed(_exc(e)))
    if not isinstance(found, dict) or any(not isinstance(found.get(k), tuple) for k in srcs):
        return _host_row(host, "did_not_run", osv_failed("the OSV answer does not cover every package"))  # fmt: skip
    return eco, srcs, found


def _members(r: RowPlan) -> list[tuple[str, str]]:
    """(bare name, target version) per package of an apt row; a change set is space-joined."""
    names, news = r.name.split(), (r.target or "").split()
    if len(names) != len(news):
        news = [r.target or ""] * len(names) if len(names) == 1 else []
    return [(n.partition(":")[0], v) for n, v in zip(names, news, strict=False) if v]


def _candidates(plan) -> dict[str, list[tuple[str, _Loc]]]:
    """bare package name -> (target version, where its row is) for every apt update row."""
    out: dict[str, list[tuple[str, _Loc]]] = {}
    rows = [("rows", i, r) for i, r in enumerate(plan.rows)]
    rows += [("admissible", i, r) for i, (r, _) in enumerate(plan.admissible)]
    for where, i, r in rows:
        if r.tree == APT and r.name and r.target:
            for name, version in _members(r):
                out.setdefault(name, []).append((version, (where, i)))
    return out


def _at_least(version: str, fix: str) -> bool:
    try:
        return DPKG.parse(version) >= DPKG.parse(fix)
    except (ValueError, TypeError):
        return False


def _annotate(plan, host: str, hits: dict[_Loc, dict[str, Vuln]]) -> None:
    for (where, i), found in sorted(hits.items()):
        vulns = tuple(found.values())
        if where == "rows":
            r = plan.rows[i]
            labs = tuple(sorted({*r.vulns, *labels(vulns)}))
            plan.rows[i] = replace(r, vulns=labs, why=f"{r.why} (fixes {_ids(vulns)})")
            continue
        r, disruptive = plan.admissible[i]
        labs = tuple(sorted({*r.vulns, *labels(vulns)}))
        plan.admissible[i] = (replace(r, vulns=labs), disruptive)
        key, note = (host, APT, r.name), f"fixes {_ids(vulns)}"
        old = plan.notes.get(key)
        plan.notes[key] = note if old is None else f"{old}; {note}"


def check(ctx, host, runner, plan) -> None:
    """Add the host's apt vulnerability rows and notes to its `HostPlan` (see the module)."""
    if ctx.osv_apt is None:  # global.cve.enabled false: nothing read, sent or added (0064 r2)
        return
    got = _read(ctx, host.id, runner)
    if isinstance(got, RowPlan):
        plan.rows.append(got)
        return
    eco, srcs, found = got
    cands = _candidates(plan)
    hits: dict[_Loc, dict[str, Vuln]] = {}
    unoffered: list[dict] = []
    unfixed: Counter[str] = Counter()
    for (source, version), binaries in sorted(srcs.items()):
        vulns = found[(source, version)]
        if not vulns:
            continue
        bare = {b.partition(":")[0] for b in binaries}
        missing: list[tuple[Vuln, str]] = []
        for v in vulns:
            fix = fix_for(v, eco, source, version, DPKG)
            if fix is None:
                unfixed.update(dict.fromkeys(binaries, 1))
                continue
            locs = [loc for b in sorted(bare) for t, loc in cands.get(b, ()) if _at_least(t, fix)]
            for loc in locs:
                hits.setdefault(loc, {})[v.id] = v
            if not locs:
                missing.append((v, fix))
        if missing:
            ids = tuple(v for v, _ in missing)
            top = max((f for _, f in missing), key=DPKG.parse)
            why = UNOFFERED.format(ids=_capped(ids), ver=top)
            plan.rows.append(RowPlan(host.id, APT, source, version, None, "needs_you", why, None,
                                     labels(ids)))  # fmt: skip
            unoffered.append({"source": source, "ids": list(labels(ids)), "fixed": top})
    _annotate(plan, host.id, hits)
    plan.apt_vulns = {"unoffered": unoffered, "unfixed": dict(sorted(unfixed.items()))}
