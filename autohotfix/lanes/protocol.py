# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What every lane offers the engine (`run_change`): one kind of tree (`pip` / `npm`), the
version scheme its decisions use, and preview / apply / rollback with the same categories
(decision 0021).

- `preview` never writes (0015): `passed` means the verdict is `apply`; a wait/refuse/hold
  is did_not_run with all_checks_ran True; a preview proven to have changed the target is
  `failed`.
- `apply` re-runs the preview, then writes; from its first write every failure is `failed`.
  It never raises once a write may have happened.
- `rollback` (0022) never raises; `ok` only when proven (0026).
- `changed_names` gives the normalised names of the real (non-no-op) changes; `plan_pickup`
  compares them against a unit's server packages (0016).
- `installed_all` lists EVERY installed package (decision 0064 rule 1), sorted by
  `(name, where)`; `osv_ecosystem` is the name OSV uses for the lane.
- `direct_installed` reads (never writes) the packages the manifest names directly with their
  installed versions; a read it could not complete raises `InventoryFailed`, never an empty
  dict (0021).
- A pip lane also has `python_version(runner, tree)`: the venv's Python as X.Y.Z, or
  `InventoryFailed` (0001; `engine/_run_python.py`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from autohotfix.config.model import Tree
from autohotfix.engine.decide import Decision, Row, Waivers
from autohotfix.lanes.result import LaneResult, RollbackResult
from autohotfix.registry import Fetcher
from autohotfix.target.runner import Runner
from autohotfix.versions.scheme import Scheme


class InventoryFailed(Exception):
    """`direct_installed` could not read the tree: `.reason` says why. Never an empty result."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Installed:
    """One installed package (decision 0064 rule 1). `name` is normalised by the lane's scheme;
    `where` is "" for pip and the lock path for npm; `direct` = the manifest names it."""

    name: str
    version: str
    where: str
    direct: bool


class Lane(Protocol):
    @property
    def kind(self) -> str: ...

    @property
    def scheme(self) -> Scheme: ...

    def preview(
        self,
        runner: Runner,
        tree: Tree,
        row: Row,
        fetcher: Fetcher,
        now: datetime,
        min_age_h: int,
        waivers: Waivers,
    ) -> LaneResult: ...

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
    ) -> LaneResult: ...

    def rollback(self, runner: Runner, tree: Tree, res: LaneResult) -> RollbackResult: ...

    def changed_names(self, decision: Decision | None) -> frozenset[str]: ...

    def direct_installed(self, runner: Runner, tree: Tree) -> dict[str, str]: ...

    def installed_all(self, runner: Runner, tree: Tree) -> tuple[Installed, ...]: ...

    @property
    def osv_ecosystem(self) -> str: ...
