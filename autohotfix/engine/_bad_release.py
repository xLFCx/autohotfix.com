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

Only a change whose real change set is exactly ONE package records (op 2026-12-07). A change
that moved several packages together (co-movers, a dependency it pulled in or added, an apt
set) records nothing: which one broke it is unknown, and holding all of them on every host
would stop innocent releases. Its row says so instead (`note`).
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
           ) -> tuple[list[str], int]:  # fmt: skip
    """When `evidence` says so: a change of exactly one package records it and returns
    (["<package>==<version>"], 0); a change of N > 1 packages records nothing and returns
    ([], N). Otherwise ([], 0). ``kind`` is the lane kind. Raises when a row cannot be
    appended."""
    if kind not in br.LANES or (cause := evidence(res)) is None:
        return [], 0
    d = res.lane.decision if res.lane is not None else None
    moved = br.real(kind, d.changes) if d is not None else []
    names = {br.normalize(kind, c.name) for c in moved}
    if len(names) > 1:
        return [], len(names)
    if len(moved) != 1:  # nothing installed, or one name twice: never a guess
        return [], 0
    return [br.record(store, host, tree, kind, moved[0], tag, cause)], 0


def note(written: list[str], several: int = 0) -> str:
    """The text appended to the failing host's row (decision 0082)."""
    if several > 1:
        return (
            f"; {several} packages moved together, so no single release is marked bad (which "
            "one broke it is unknown; hold the culprit with a package hold if it is known) "
            "(decision 0082)"
        )
    if not written:
        return ""
    return f"; {', '.join(written)} now held on every other host as a bad release (decision 0082)"


def row_note(p: dict) -> str:
    """`note` of a change row's payload (`bad_releases`, `bad_releases_skipped`)."""
    return note(p.get("bad_releases") or [], p.get("bad_releases_skipped") or 0)
