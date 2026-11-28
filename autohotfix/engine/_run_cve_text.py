# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The row text of vulnerable packages (decision 0065): pure helpers for engine/_run_cve.py,
and `keep_vuln_text`, which keeps the ids in a why that a later step rewrites (0065 r1:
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
