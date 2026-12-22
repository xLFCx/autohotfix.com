# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm lane phase 1: owner home, fingerprints, resolve in a temp copy, lock diff, registry
facts, decide, `npm ls` baseline.

Nothing here writes to the tree (decision 0015): npm resolves `--package-lock-only
--ignore-scripts` inside a `mktemp -d` copy of package.json, the lock and the tree's
`.npmrc` (if any), with npm's cache and logs in that temp dir too (final review I2a, I3). The temp
dir is removed on every path once it exists, and the real files are fingerprinted again afterwards;
a difference is `failed`. Every other failure is did_not_run.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from autohotfix.engine.decide import Change, Decision, Row, Waivers, decide
from autohotfix.lanes._common import _exc, _Lane, _Stop
from autohotfix.lanes.npm import _deps
from autohotfix.lanes.npm._consts import _NPM_QUIET, _T_RESOLVE, LOCK
from autohotfix.lanes.npm._manifest import (
    LockEntry,
    LockError,
    lock_changes,
    lock_refusal,
    range_names,
    read_lock,
    real_package,
    sync_package_json,
)
from autohotfix.lanes.npm._probe import (
    Fingerprint,
    copy_npmrc,
    fingerprint,
    lock_path,
    mktemp,
    owner_home,
    ran,
    read,
    rm_tmp,
    tmp_dirs,
)
from autohotfix.lanes.pins import PinSyncRefused
from autohotfix.lanes.result import LaneResult
from autohotfix.registry import Fetcher, LookupFailed, ReleaseInfo, npm_release
from autohotfix.versions.scheme import NPM

_REASON_MAX = 250


@dataclass(frozen=True)
class _Plan:
    home: str
    before: Fingerprint
    new_pkg: bytes
    new_lock: bytes
    changes: tuple[Change, ...]
    removed: tuple[str, ...]
    baseline: tuple[_deps.Problem, ...]


def _facts(fetcher: Fetcher, changes: tuple[Change, ...], new: dict[str, LockEntry]) -> dict:
    """Looked up by the REAL package name (an alias's `name`, launch review r4; `lock_refusal`
    already refused an entry whose real package cannot be told), then renamed to the lock path
    decide judges."""
    facts: dict[tuple[str, str], ReleaseInfo | LookupFailed] = {}
    for c in changes:
        try:
            info = npm_release(fetcher, real_package(c.name, new[c.name]), c.new)
            facts[(c.name, c.new)] = replace(info, name=c.name)
        except LookupFailed as e:
            facts[(c.name, c.new)] = LookupFailed(c.name, c.new, e.reason)
    return facts


def _eresolve(stderr: bytes) -> str | None:
    """None unless npm said ERESOLVE; then the line that names the blocker ("Could not
    resolve dependency", else "While resolving", else the first ERESOLVE line), bounded."""
    lines = [ln.strip() for ln in stderr.decode("utf-8", "replace").splitlines()]
    if not any("ERESOLVE" in ln for ln in lines):
        return None
    for key in ("Could not resolve dependency", "While resolving", "ERESOLVE"):
        found = next((ln for ln in lines if key in ln), None)
        if found is not None:
            return found[:_REASON_MAX]
    return None


def _before_flags(lane: _Lane, row: Row, new_pkg: str, fetcher: Fetcher) -> tuple[str, ...]:
    """0001 (amended 2026-12-22): a `^`/`~` spec admits releases newer than the target, so npm
    resolves as of 1 ms after the target was published. Empty for exact specs, and for a
    target the registry does not date: decide refuses that one. A failed lookup stops."""
    times: list[datetime] = []
    for name in range_names(new_pkg, [n for n, _ in row.named]):
        try:
            info = npm_release(fetcher, name, dict(row.named)[name])
        except LookupFailed as e:
            lane.miss("registry", f"lookup failed: {name}@{e.version}: {e.reason}"[:300])
            raise _Stop("did_not_run") from None
        if info.published_at is None:
            return ()
        times.append(info.published_at)
    if not times:
        return ()
    at = (max(times) + timedelta(milliseconds=1)).astimezone(UTC)
    return (f"--before={at.strftime('%Y-%m-%dT%H:%M:%S')}.{at.microsecond // 1000:03d}Z",)


def _resolve(
    lane: _Lane, tmp: str, row: Row, fetcher: Fetcher, now: datetime, min_age_h: int,
    waivers: Waivers, home: str, before: Fingerprint,
) -> tuple[_Plan | None, Decision]:  # fmt: skip
    tpkg, tlock = posixpath.join(tmp, "package.json"), posixpath.join(tmp, LOCK)
    res = lane.call("temp_copy", ["cp", "-p", "--", lane.man, lock_path(lane), tmp])
    ran(lane, "temp_copy", res, "cp")
    copy_npmrc(lane, tmp)
    old_pkg = read(lane, "temp_read", tpkg)
    old_lock = read(lane, "temp_read", tlock)
    prow = Row(row.host_id, row.tree, tuple((f"node_modules/{n}", v) for n, v in row.named))
    try:
        new_pkg = sync_package_json(old_pkg.decode("utf-8"), dict(row.named)).encode("utf-8")
    except UnicodeDecodeError:
        lane.miss("pin_sync", "package.json is not UTF-8")
        raise _Stop("did_not_run") from None
    except PinSyncRefused as e:
        lane.step("pin_sync", False, f"manifest: {e}")
        return None, Decision("refuse", f"manifest: {e}", None, ())
    lane.step("pin_sync", True, "package.json specs synced in the temp copy")
    ran(lane, "temp_write", lane.call("temp_write", ["tee", "--", tpkg], input=new_pkg), "tee")
    argv = ["npm", "install", "--prefix", tmp, "--package-lock-only", "--ignore-scripts"]
    argv += [*_NPM_QUIET, *tmp_dirs(tmp)]
    dated = _before_flags(lane, row, new_pkg.decode("utf-8"), fetcher)
    res = lane.call("resolve", [*argv, *dated], timeout=_T_RESOLVE, home=home)
    if dated and res is not None and res.rc != 0:
        # a package the target needs can be published just after it: resolve without the date
        lane.step("resolve_dated", True, f"npm exited {res.rc} with {dated[0]}; without it now")
        dated = ()
        res = lane.call("resolve", argv, timeout=_T_RESOLVE, home=home)
    if res is not None and res.rc != 0:
        line = _eresolve(res.stderr)
        if line is not None:  # 0009: another package's range blocks the target
            lane.step("resolve", False, line)
            d = decide(prow, (), {}, now, min_age_h, waivers, blocked_by=line, scheme=NPM)
            return None, d
    ran(lane, "resolve", res, "npm install --package-lock-only")
    lane.step("resolve", True, " ".join(("lock resolved in the temp copy", *dated)))
    new_lock = read(lane, "temp_read", tlock)
    try:
        old = read_lock(old_lock.decode("utf-8"))
        new = read_lock(new_lock.decode("utf-8"))
    except (LockError, UnicodeDecodeError) as e:
        lane.miss("lock_diff", f"lock unreadable: {e}"[:300])
        raise _Stop("did_not_run") from None
    reason = lock_refusal(old, new)  # ruling: before lock_changes and decide
    if reason is not None:
        lane.step("lock_check", False, reason)
        return None, Decision("refuse", reason, None, ())
    lane.step("lock_check", True, "every changed entry comes from the registry")
    changes, removed = lock_changes(old, new)
    lane.before = _before(old, changes, removed)
    shown = [f"{c.name} {c.old} -> {c.new}" for c in changes] + [f"{p} removed" for p in removed]
    lane.step("plan", True, ", ".join(shown) or "-")
    facts = _facts(fetcher, changes, new)
    failed = sorted(f"{k[0]}@{k[1]}" for k, v in facts.items() if isinstance(v, LookupFailed))
    lane.step("registry", not failed, "lookup failed: " + ", ".join(failed) if failed else "ok")
    decision = decide(prow, changes, facts, now, min_age_h, waivers, scheme=NPM)
    if decision.verdict != "apply":
        return None, decision
    base = _deps.baseline(lane, home, tmp_dirs(tmp))
    return _Plan(home, before, new_pkg, new_lock, changes, removed, base), decision


def _before(
    old: dict[str, LockEntry], changes: tuple[Change, ...], removed: tuple[str, ...]
) -> dict[str, str]:
    paths = [c.name for c in changes if c.old is not None] + list(removed)
    return {p: old[p].version for p in sorted(paths)}


def decide_phase(
    lane: _Lane, row: Row, fetcher: Fetcher, now: datetime, min_age_h: int, waivers: Waivers
) -> tuple[_Plan, Decision] | LaneResult:
    """Preview + registry + decide. Writes nothing. A LaneResult means stop with that result."""
    if not lane.owner_ok():  # 0012: refused before any other command is sent
        return lane.result("did_not_run", False, None)
    try:
        home = owner_home(lane)
        before = fingerprint(lane, "fingerprint_before", home)
        if before is None:
            raise _Stop("did_not_run")
        lane.step("fingerprint_before", True, f"package.json sha256 {str(before[0])[:12]}")
    except _Stop as s:
        return lane.result(s.outcome, False, None)
    except Exception as e:  # noqa: BLE001 - nothing written: did_not_run, never escape
        lane.miss("unexpected_error", _exc(e))
        return lane.result("did_not_run", False, None)

    plan: _Plan | None = None
    decision: Decision | None = None
    stop: _Stop | None = None
    try:
        tmp = mktemp(lane)
        try:
            plan, decision = _resolve(
                lane, tmp, row, fetcher, now, min_age_h, waivers, home, before
            )
        finally:
            rm_tmp(lane, tmp)
    except _Stop as s:
        stop = s
    except Exception as e:  # noqa: BLE001 - nothing written to the tree: did_not_run
        lane.miss("unexpected_error", _exc(e))
        stop = _Stop("did_not_run")

    # 0015: taken after the LAST preview read and the temp cleanup, on every path.
    try:
        after = fingerprint(lane, "fingerprint_after", home)
    except Exception as e:  # noqa: BLE001
        lane.miss("fingerprint_after", _exc(e))
        after = None
    if after is None:
        return lane.result("did_not_run", False, decision)
    if after != before:
        lane.step("fingerprint_after", False, "preview changed the target")
        return lane.result("failed", False, decision)
    lane.step("fingerprint_after", True, "unchanged")
    if stop is not None or decision is None:
        return lane.result(stop.outcome if stop else "did_not_run", False, None)
    if plan is None or decision.verdict != "apply":
        lane.step("decide", False, f"{decision.verdict}: {decision.reason}")
        # refuse/wait/hold/held_upstream: a complete verdict, nothing attempted (0024).
        return lane.result("did_not_run", decision.verdict != "did_not_run", decision)
    lane.step("decide", True, f"apply: {decision.reason}")
    return plan, decision
