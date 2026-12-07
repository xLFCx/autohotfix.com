# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip lane phase 1: venv, fingerprints, dry-run plan, other packages' ranges (0009),
`pip check` baseline (0020), registry facts, decide, pin pre-check.

Nothing here writes. Every failure is did_not_run, except a preview proven to have changed
the target (decision 0015), which is `failed`.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field, replace
from datetime import datetime

from autohotfix.engine.decide import Change, Decision, Row, Waivers, decide
from autohotfix.lanes._common import _exc, _Lane, _short, _Stop
from autohotfix.lanes._pipparse import (
    Fingerprint,
    no_wheel,
    parse_artifacts,
    parse_fingerprint,
    parse_hashes,
    parse_report,
    parse_requires,
    requirements,
    same_version,
)
from autohotfix.lanes._snippets import FINGERPRINT_SNIPPET
from autohotfix.lanes.pins import (
    PinSyncRefused,
    first_include_line,
    pinned_names,
    sync_requirements,
)
from autohotfix.lanes.pip import _artifact as _a
from autohotfix.lanes.pip import _deps
from autohotfix.lanes.pip._consts import _PIP_ENV, _PIP_INDEX, _PIP_QUIET, _T_FP, _T_PLAN
from autohotfix.lanes.result import LaneResult
from autohotfix.registry import Fetcher, LookupFailed
from autohotfix.versions import normalize_name


@dataclass(frozen=True)
class _Plan:
    py: str
    before: Fingerprint
    changes: tuple[Change, ...]
    requires: dict[str, tuple[str, ...]] = field(default_factory=dict)  # new requires_dist
    baseline: tuple[str, ...] = ()  # `pip check` lines before install (0020)
    # why a pre-write check refused (artifact check 0002, pin pre-check 0010); None = none did
    pin_precheck: str | None = None
    # name -> the exact checked file: (files.pythonhosted.org url, sha256) (0002, 2026-12-05)
    artifacts: dict[str, tuple[str, str]] = field(default_factory=dict)
    meta: dict[str, tuple] = field(default_factory=dict)  # installed METADATA digests, 0002


def fingerprint(lane: _Lane, name: str, py: str) -> Fingerprint | None:
    res = lane.call(name, [py, "-I", "-B", "-c", FINGERPRINT_SNIPPET, lane.man], timeout=_T_FP)
    if res is None:
        return None
    if res.rc != 0:
        lane.miss(name, f"fingerprint exited {res.rc}: {_short(res.stderr)}")
        return None
    try:
        return parse_fingerprint(res.stdout)
    except ValueError as e:
        lane.miss(name, f"fingerprint unreadable: {e}")
        return None


def plan(lane: _Lane, row: Row) -> _Plan:
    """Dry run, then the write-free proof (0015)."""
    return prove_unchanged(lane, dry_run(lane, row))


def dry_run(lane: _Lane, row: Row) -> _Plan:
    """venv, fingerprint before, pip's dry run. Every python read runs -I -B (no bytecode)."""
    py = _venv(lane)
    _a.source_check(lane, py)  # 0002 (B5 review C1): PyPI-only trees; raises before the dry run
    reqs = requirements(row)
    if reqs is None:
        lane.miss("plan", "unparseable name or version in the row")
        raise _Stop("did_not_run")
    before = fingerprint(lane, "fingerprint_before", py)
    if before is None:
        raise _Stop("did_not_run")
    lane.before = before.versions()
    lane.step("fingerprint_before", True, f"manifest sha256 {before.sha256[:12]}")
    argv = [*_PIP_ENV, py, "-I", "-B", "-m", "pip", "install", "--dry-run", "--quiet"]
    argv += ["--only-binary=:all:", *_PIP_INDEX]
    argv += ["--report", "-", *_PIP_QUIET]
    res = lane.call("plan", [*argv, *reqs], timeout=_T_PLAN)
    if res is None:
        raise _Stop("did_not_run")
    if res.rc != 0:
        nowheel = no_wheel(res.stderr, reqs)
        if b"--report" in res.stderr:
            lane.miss("plan", "pip too old for --report")
        elif nowheel is not None:
            lane.miss(
                "plan",
                f"no wheel, or no such version reachable, for {nowheel} "
                "(source builds are not allowed)",
            )
        else:
            lane.miss("plan", f"pip dry run exited {res.rc}: {_short(res.stderr)}")
        raise _Stop("did_not_run")
    try:
        items = parse_report(res.stdout)
        requires = parse_requires(res.stdout)
        lane.artifacts = parse_artifacts(res.stdout)
        hashes = parse_hashes(res.stdout)
        installed = before.versions()
        changes = tuple(
            Change(normalize_name(n), installed.get(normalize_name(n)), v) for n, v in items
        )
        # pip omits a requirement that is already satisfied: report it as a no-op change.
        listed = {c.name for c in changes}
        for n, v in row.named:
            key, have = normalize_name(n), installed.get(normalize_name(n))
            if key not in listed and have is not None and same_version(have, v):
                changes += (Change(key, have, v),)
    except ValueError as e:
        lane.miss("plan", f"pip report unreadable: {e}")
        raise _Stop("did_not_run") from e
    lane.step("plan", True, ", ".join(f"{c.name} {c.old} -> {c.new}" for c in changes) or "-")
    arts = {
        k: (u, hashes[k]) for k, u in lane.artifacts.items() if k in hashes and _a._pypi_file(u)
    }
    return _Plan(py, before, changes, requires, artifacts=arts)


def prove_unchanged(lane: _Lane, p: _Plan) -> _Plan:
    """0015: taken after the LAST preview read, so it covers every one of them."""
    after = fingerprint(lane, "fingerprint_after_plan", p.py)
    if after is None:
        raise _Stop("did_not_run")
    if after != p.before:
        # 0015: the preview wrote something. That is a write, so never did_not_run.
        lane.step("fingerprint_after_plan", False, "preview changed the target")
        raise _Stop("failed")
    lane.step("fingerprint_after_plan", True, "unchanged")
    return p


def _venv(lane: _Lane) -> str:
    for d in ("venv", ".venv"):
        py = posixpath.join(lane.tree.path, d, "bin", "python")
        res = lane.call("venv", ["test", "-x", py])
        if res is None:
            raise _Stop("did_not_run")
        if res.rc == 0:
            lane.step("venv", True, py)
            return py
        if res.rc != 1:
            lane.miss("venv", f"venv probe failed (rc {res.rc})")
            raise _Stop("did_not_run")
    lane.miss("venv", "no venv")
    raise _Stop("did_not_run")


def _pin_precheck(lane: _Lane, decision: Decision) -> str | None:
    """0010: refuse before any write a manifest whose pins cannot be synced safely.

    Reads the manifest as the owner and dry-runs the sync in memory; the write phase reads it
    again (the file may change in between) and keeps its own check. Returns None, or why the
    sync is refused. Raises _Stop when the manifest could not be read.
    """
    raw = lane.read("pin_precheck", lane.man)
    if raw is None:
        raise _Stop("did_not_run")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        lane.miss("pin_precheck", "manifest is not UTF-8")
        raise _Stop("did_not_run") from None
    reason: str | None = None
    sources = _a.manifest_sources(text)  # 0002 (B5 review C1): PyPI-only trees
    if sources:
        reason = f"source: the manifest names a package source other than PyPI ({sources[0]})"
    try:
        sync_requirements(text, {c.name: c.new for c in decision.changes})
    except (PinSyncRefused, ValueError) as e:
        reason = reason or f"manifest: {e}"
    if reason is None:
        include = first_include_line(text)
        pinned = pinned_names(text)
        for c in decision.changes:
            if c.old is not None and same_version(c.old, c.new):
                continue
            if c.name not in pinned and include is not None:
                reason = (
                    f"manifest: {c.name} may be pinned in an included file ({include}), "
                    "which v1 does not edit"
                )
                break
    if reason is None:
        lane.step("pin_precheck", True, "manifest pins can be synced")
        return None
    lane.step("pin_precheck", False, reason)
    return reason


def _decide_phase(
    lane: _Lane,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    min_age_h: int,
    waivers: Waivers,
) -> tuple[_Plan, Decision] | LaneResult:
    """Preview + registry + decide. Writes nothing. A LaneResult means stop with that result."""
    if not lane.owner_ok():
        # 0012: package work never runs as root; refused before any other command is sent.
        return lane.result("did_not_run", False, None)
    try:
        p = dry_run(lane, row)
        blocked = None
        try:
            if _deps.real_changes(p.changes):  # nothing to install: no range or baseline check
                blocked = _deps.blocked_by(lane, p.py, p.changes, p.requires)
                base, meta = (
                    _deps.baseline(lane, p.py),
                    _a.installed_metadata(lane, p.py, p.changes),
                )
                p = replace(p, baseline=base, meta=meta)
        except Exception as e:  # _Stop included: the dry run still needs its proof (0015)
            if not isinstance(e, _Stop):
                lane.miss("unexpected_error", _exc(e))
            prove_unchanged(lane, p)  # 0015: a changed target raises _Stop("failed")
            raise _Stop(e.outcome if isinstance(e, _Stop) else "did_not_run") from e
        p = prove_unchanged(lane, p)
        facts = _a._facts(fetcher, p.changes)
        failed = sorted(f"{k[0]}=={k[1]}" for k, v in facts.items() if isinstance(v, LookupFailed))
        lane.step("registry", not failed, "lookup failed: " + ", ".join(failed) if failed else "ok")
        decision = decide(row, p.changes, facts, now, min_age_h, waivers, blocked_by=blocked)
        if decision.verdict == "apply":
            lane.step("decide", True, f"apply: {decision.reason}")
            why = _a.provenance_check(lane, p.meta, decision, fetcher)
            why = why or _a._artifact_check(lane, p.artifacts, decision, facts)
            p = replace(p, pin_precheck=why or _pin_precheck(lane, decision))
            if p.pin_precheck is not None:
                decision = Decision("refuse", p.pin_precheck, None, decision.changes)
    except _a.SourceRefused as s:  # a complete verdict before any write, as the pin pre-check
        return lane.result("did_not_run", True, Decision("refuse", s.reason, None, ()))
    except _Stop as s:
        return lane.result(s.outcome, False, None)
    except Exception as e:  # noqa: BLE001 - nothing written yet: did_not_run, never escape
        lane.miss("unexpected_error", _exc(e))
        return lane.result("did_not_run", False, None)
    if p.pin_precheck is not None:
        return lane.result("did_not_run", True, decision)  # the pre-check step carries the reason
    if decision.verdict != "apply":
        lane.step("decide", False, f"{decision.verdict}: {decision.reason}")
        # refuse/wait/hold/held_upstream: a complete verdict, nothing attempted (0024).
        return lane.result("did_not_run", decision.verdict != "did_not_run", decision)
    return p, decision
