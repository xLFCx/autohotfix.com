# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""When a failed change makes its new versions bad releases (decision 0082), and the record.

Evidence, from the ChangeResult alone:
- `rolled_back`: the install passed its own checks, something after it failed (a pickup, a
  health check, a shipped unit), and the rollback is proven: the old versions are healthy
  again, so the new ones are the cause.
- `rollback_failed`: something was installed and the rollback is not proven, unless the
  package rollback itself proved the old versions back (then the failure remains on the old
  versions: not evidence). The cause is unknown; holding one exact version elsewhere is cheap.
- nothing otherwise: a change that passed, did not run, sent no install, an install that
  failed by itself (a download, a lock, a dpkg error may be the host or the network), or a
  failure that remains on the old versions.
"""

from __future__ import annotations

from autohotfix.engine.change import ChangeResult
from autohotfix.state import bad_releases as br
from autohotfix.state.store import Store


def evidence(res: ChangeResult) -> str | None:
    """`rolled_back`, `rollback_failed` or None (see the module doc)."""
    lane = res.lane
    if res.outcome != "failed" or lane is None or lane.install_sent is not True:
        return None
    if res.rollback == "ok":
        return "rolled_back" if res.installed_ok is True else None
    if res.rollback == "failed":
        return None if res.restored is True else "rollback_failed"
    return None


def record(store: Store, host: str, tree: str, kind: str, res: ChangeResult, tag: str
           ) -> list[str]:  # fmt: skip
    """Record each real change of the set as a bad release when `evidence` says so; returns
    `<package>==<version>` of each row written ([] when none). ``kind`` is the lane kind. Raises
    when a row cannot be appended."""
    if kind not in br.LANES or (cause := evidence(res)) is None:
        return []
    d = res.lane.decision if res.lane is not None else None
    if d is None or not d.changes:
        return []
    return br.record(store, host, tree, kind, d.changes, tag, cause)


def note(written: list[str]) -> str:
    """The text appended to the failing host's row (decision 0082)."""
    if not written:
        return ""
    return f"; {', '.join(written)} now held on every other host as a bad release (decision 0082)"
