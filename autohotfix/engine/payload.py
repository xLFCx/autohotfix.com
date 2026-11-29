# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The ledger payloads of a lane run, shared by `lane` (cli.py) and `run` (engine/run.py),
so both write exactly the same rows (needs-human, holds and the breaker read them).

- `payload(res)`: a preview (LaneResult) or a change (ChangeResult) as a dict.
- `refusal(detail, kind)`: a did_not_run payload for a run stopped before the lane.
- `apply_payload(res, tree, tag, host_id)`: the `change_<lane>` row of an apply, plus the
  separate hold row (`_hold`) when the rollback is not proven (decision 0026).
- `broken_payload(...)`: decisions 0021/0040, when the result itself cannot be built.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import asdict

from autohotfix.engine._rollback_flow import hold_reason
from autohotfix.engine.change import ChangeResult
from autohotfix.lanes.result import LaneResult


def _snapshot_summary(snap: dict[str, str]) -> dict:
    text = "".join(f"{n}\t{v}\n" for n, v in sorted(snap.items()))
    return {"count": len(snap), "sha256": hashlib.sha256(text.encode()).hexdigest()}


def lane_payload(res: LaneResult) -> dict:
    d = res.decision
    out = {
        "outcome": res.outcome,
        "all_checks_ran": res.all_checks_ran,
        "decision": None
        if d is None
        else {
            "verdict": d.verdict,
            "reason": d.reason,
            "eligible_at": d.eligible_at.isoformat() if d.eligible_at else None,
        },
        "changes": [asdict(c) for c in (d.changes if d else ())],
        "steps": [asdict(s) for s in res.steps],
        "backups": list(res.backups),
        "root_drift": list(res.root_drift),
        "install_sent": res.install_sent,
        "write_sent": res.write_sent,
        "before": dict(res.before),
        "after": None if res.after is None else dict(res.after),
        "manifest_restored": res.manifest_restored,
        "artifacts": dict(res.artifacts),
    }
    if res.pkg_snapshot:
        out["pkg_snapshot"] = _snapshot_summary(res.pkg_snapshot)
    return out


def payload(res: LaneResult | ChangeResult) -> dict:
    if isinstance(res, LaneResult):
        return lane_payload(res)
    base = lane_payload(res.lane) if res.lane is not None else refusal(res.refused or "")
    if res.refused_before_write:  # decision 0047: the marker the breaker reads
        base["refused_before_write"] = True
    return base | {
        "outcome": res.outcome,
        "all_checks_ran": res.all_checks_ran,
        "pickups": [asdict(p) | {"unit": p.unit or None} for p in res.pickups],
        "rollback": res.rollback,
        "rollback_steps": [asdict(s) for s in res.rollback_steps],
        "refused": res.refused,
        "host_hold": res.host_hold,
    }


def refusal(detail: str, kind: str = "lane_pip_plan") -> dict:
    change = {
        "pickups": [],
        "rollback": "not_needed",
        "rollback_steps": [],
        "refused": detail,
        "host_hold": False,
    }
    return (change if kind.startswith("change_") else {}) | {
        "outcome": "did_not_run",
        "all_checks_ran": False,
        "decision": None,
        "changes": [],
        "steps": [{"name": "precondition", "ok": False, "detail": detail}],
        "backups": [],
        "root_drift": [],
        "install_sent": False,
        "write_sent": False,
        "before": {},
        "after": None,
        "manifest_restored": None,
        "artifacts": {},
    }


def _get(fn, default):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - best-effort salvage, each field on its own
        return default


def broken_payload(
    res: object, kind: str, msg: str, host_id: str | None = None, tag: str | None = None
) -> tuple[int, dict, str]:
    """0021/0040: the change ran but its result could not be built. Record its own outcome
    with the error and salvage the rollback facts, each on its own (Task 2 carry-forward):
    install_sent and write_sent (assumed True when unreadable: they may have run), backups, before,
    and host_hold. Exit 1 unless the outcome is did_not_run (nothing was written)."""
    outcome = _get(lambda: res.outcome, "failed")  # type: ignore[attr-defined]
    if outcome not in ("passed", "failed", "did_not_run"):
        outcome = "failed"
    lane = _get(lambda: res.lane if isinstance(res, ChangeResult) else res, None)
    lane_ok = _get(lambda: isinstance(res, ChangeResult) or hasattr(res, "install_sent"), False)

    def _flag(name: str) -> bool:
        if not lane_ok:
            return True
        if lane is None:
            return False  # refused before the lane ran
        val = _get(lambda: getattr(lane, name), True)
        return val if isinstance(val, bool) else True

    sent, wrote = _flag("install_sent"), _flag("write_sent")
    payload = {
        "outcome": outcome,
        "all_checks_ran": _get(
            lambda: res.all_checks_ran,  # type: ignore[attr-defined]
            False,
        )
        is True,
        "mode": "apply",
        "payload_error": msg,
        "install_sent": sent,
        "write_sent": wrote,
        "backups": _get(lambda: [str(b) for b in lane.backups], []) if lane else [],
        "before": _get(lambda: {str(k): str(v) for k, v in lane.before.items()}, {})
        if lane
        else {},
        "_kind": kind,
    }
    hold = _get(lambda: res.host_hold, None)  # type: ignore[attr-defined]
    if isinstance(hold, bool):
        payload["host_hold"] = hold
    payload["tag"] = tag
    if hold is True and host_id is not None:
        why = _get(
            lambda: hold_reason(res.rollback_steps),  # type: ignore[attr-defined]
            "rollback not proven",
        )
        payload["hold_reason"] = why
        payload["_hold"] = {"host": host_id, "tag": tag, "reason": why}
    return (2 if outcome == "did_not_run" else 1), payload, f"cannot build the result: {msg}"


def apply_payload(
    res: ChangeResult, tree: str, tag: str, host_id: str, build: Callable = payload
) -> dict:
    """The apply-mode change row. Raises when the result cannot be built (the caller then
    uses `broken_payload`). A `_hold` key carries the hold row to write first (0026).
    ``build`` is `payload` (the CLI passes its own module name, which its tests replace)."""
    out = build(res) | {"mode": "apply", "tree": tree}
    out["tag"] = tag
    if res.host_hold:
        why = hold_reason(res.rollback_steps)
        out["hold_reason"] = why  # the change row is also a hold (state/holds.py)
        out["_hold"] = {"host": host_id, "tag": tag, "reason": why}
    return out
