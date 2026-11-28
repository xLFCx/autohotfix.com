# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The row text of vulnerable packages (decision 0065): pure helpers for engine/_run_cve.py,
`final_note` (engine/_run_host.py: "fixes" only on a row that installs), and `keep_vuln_text`, which keeps the ids in a why that a later step rewrites (0065 r1:
engine/_run_watch.py, engine/_run_change.py). Only validated `Vuln.label`s are printed."""

from __future__ import annotations

from datetime import UTC, datetime

from autohotfix.cve import Vuln
from autohotfix.engine.schedule import RowPlan


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def labels(vulns: tuple[Vuln, ...]) -> tuple[str, ...]:
    return tuple(sorted(v.label for v in vulns))


def _ids(vulns: tuple[Vuln, ...]) -> str:
    return ", ".join(labels(vulns))


def _young(ids: str, young: tuple[str, datetime], lane, host_id: str, tree: str, name: str):
    v, at = young
    return (
        f"{ids} fixed in {v}, eligible at {_iso(at)}; now only by hand: autohotfix lane "
        f"{lane.kind} --host {host_id} --tree {tree} --pkg {name}=={v} --waive-age --by … "
        "--reason … (decision 0066)"
    )


def _major(ids: str, v: str, kind: str) -> str:
    return (
        f"{ids} fixed only in major {v}; major {v} is never automatic; run `autohotfix lane "
        f"{kind} --allow-major --by … --reason …` (decision 0007)"
    )


def _no_release(ids: str, top: str) -> str:
    return f"{ids} fixed in {top}, but no release at or above it can be installed"


def keep_vuln_text(old: RowPlan, new_why: str) -> str:
    """`new_why`, naming the row's vulnerabilities again when it has any (decision 0065 r1)."""
    if not old.vulns:
        return new_why
    return f"{new_why}; known vulnerability {', '.join(old.vulns)}"


INSTALLS = ("apply_now", "apply_in_window", "queued")  # the statuses of a row that installs


def fix_text(status: str, target: str | None, ids: str) -> str:
    """`fixes <ids>` on a row that installs, else `<target> would fix <ids>` (0065 r2)."""
    return f"fixes {ids}" if status in INSTALLS else f"{target} would fix {ids}"


def final_note(note: str | None, row: RowPlan) -> str | None:
    """An admissible row's note once `place()` gave the final status: a row that does not
    install (outside_window) says `<target> would fix` instead of `fixes` (0065 r2)."""
    if note is None or row.status in INSTALLS:
        return note
    parts = note.split("; ")
    return "; ".join(fix_text(row.status, row.target, p[6:]) if p.startswith("fixes ") else p
                     for p in parts)  # fmt: skip
