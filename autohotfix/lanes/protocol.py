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
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from autohotfix.config.model import Tree
from autohotfix.engine.decide import Decision, Row, Waivers
from autohotfix.lanes.result import LaneResult, RollbackResult
from autohotfix.registry import Fetcher
from autohotfix.target.runner import Runner
from autohotfix.versions.scheme import Scheme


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
