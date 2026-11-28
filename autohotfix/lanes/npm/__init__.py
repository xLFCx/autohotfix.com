# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm lane: write-free preview in a temp copy -> decide -> backups -> in-place writes ->
`npm ci` as the owner -> version re-read -> `npm ls` check.

Category rule (decision 0021): until the first backup is sent, any failure is did_not_run
(or a refuse/hold decision); from then on every failure is `failed`. A preview proven to
have changed the tree is `failed` (0015). All npm and node commands run as the tree owner
with the owner's home (0012). Rollback (0022): `_rollback`.

Layout: `_preview` (home, fingerprints, temp resolve, lock diff, facts, decide), `_write`
(backups, writes, install, verify, restore), `_rollback` (manifests back in place, `npm ci`,
old versions verified), `_probe` (home, fingerprint, temp dir
reads), `_deps` (`npm ls` problems, 0020), `_manifest`
(package.json spec edit and lock diff, pure). `NPM_LANE` is this lane behind the lane
protocol (`lanes.protocol.Lane`).
"""

from __future__ import annotations

from datetime import datetime

from autohotfix.config.model import Tree
from autohotfix.engine.decide import Decision, Row, Waivers
from autohotfix.lanes._common import TAG_RE, _Lane
from autohotfix.lanes.npm._inventory import direct_installed, installed_all
from autohotfix.lanes.npm._preview import decide_phase
from autohotfix.lanes.npm._probe import package_name
from autohotfix.lanes.npm._rollback import rollback_npm
from autohotfix.lanes.npm._write import write
from autohotfix.lanes.protocol import Installed
from autohotfix.lanes.result import LaneResult, RollbackResult
from autohotfix.registry import Fetcher
from autohotfix.target.runner import Runner
from autohotfix.versions.scheme import NPM, Scheme

__all__ = ["NPM_LANE", "apply_npm", "preview_npm", "rollback_npm"]


def _check_args(tree: Tree, row: Row, tag: str | None, now: datetime) -> None:
    if tree.kind != "npm":
        raise ValueError(f"not an npm tree: {tree.path}")
    if tree.manifest != "package.json":
        raise ValueError(f"an npm tree's manifest must be package.json: {tree.path}")
    if row.tree != tree.path:
        raise ValueError(f"row is for {row.tree!r}, not {tree.path!r}")
    if tag is not None and (not isinstance(tag, str) or not TAG_RE.fullmatch(tag)):
        raise ValueError(f"unsafe tag: {tag!r}")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")


def preview_npm(
    runner: Runner,
    tree: Tree,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    min_age_h: int,
    waivers: Waivers,
) -> LaneResult:
    """Everything apply_npm does before its first write, and nothing to the tree (0015).
    "passed" means the verdict is `apply`; wait/refuse/hold is did_not_run with
    all_checks_ran True."""
    _check_args(tree, row, None, now)
    lane = _Lane(runner, tree)
    out = decide_phase(lane, row, fetcher, now, min_age_h, waivers)
    if isinstance(out, LaneResult):
        return out
    return lane.result("passed", not lane.incomplete, out[1])


def apply_npm(
    runner: Runner,
    tree: Tree,
    row: Row,
    fetcher: Fetcher,
    now: datetime,
    min_age_h: int,
    waivers: Waivers,
    tag: str,
) -> LaneResult:
    _check_args(tree, row, tag, now)
    lane = _Lane(runner, tree)
    out = decide_phase(lane, row, fetcher, now, min_age_h, waivers)
    if isinstance(out, LaneResult):
        return out
    return write(lane, out[0], out[1], now, tag)


class _NpmLane:
    """The npm lane behind the lane protocol."""

    kind = "npm"
    osv_ecosystem = "npm"
    scheme: Scheme = NPM

    def preview(
        self,
        runner: Runner,
        tree: Tree,
        row: Row,
        fetcher: Fetcher,
        now: datetime,
        min_age_h: int,
        waivers: Waivers,
    ) -> LaneResult:
        return preview_npm(runner, tree, row, fetcher, now, min_age_h, waivers)

    def apply(
        self,
        runner: Runner,
        tree: Tree,
        row: Row,
        fetcher: Fetcher,
        now: datetime,
        min_age_h: int,
        waivers: Waivers,
        tag: str,
    ) -> LaneResult:
        return apply_npm(runner, tree, row, fetcher, now, min_age_h, waivers, tag)

    def rollback(self, runner: Runner, tree: Tree, res: LaneResult) -> RollbackResult:
        return rollback_npm(runner, tree, res)

    def changed_names(self, decision: Decision | None) -> frozenset[str]:
        """Package names (last lock-path segment) of the real (non-no-op) changes."""
        out: set[str] = set()
        for c in decision.changes if decision is not None else ():
            try:
                if c.old is not None and self.scheme.parse(c.old) == self.scheme.parse(c.new):
                    continue
            except ValueError:
                if c.old == c.new:
                    continue
            out.add(package_name(c.name))
        return frozenset(out)

    def direct_installed(self, runner: Runner, tree: Tree) -> dict[str, str]:
        """package.json's own dependencies with the lock's hoisted versions (read-only)."""
        return direct_installed(runner, tree)

    def installed_all(self, runner: Runner, tree: Tree) -> tuple[Installed, ...]:
        """Every installed package, read-only (decision 0064 rule 1)."""
        return installed_all(runner, tree)


NPM_LANE = _NpmLane()
