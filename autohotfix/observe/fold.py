# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Fold one sample into an hourly aggregate document (decision 0056 r6). Pure."""

from __future__ import annotations

import copy
from typing import Any

from autohotfix.observe import Sample


def _empty() -> dict[str, Any]:
    return {
        "samples": 0,
        "missing": {},
        "load_per_core_sum": 0.0,
        "load_per_core_max": 0.0,
        "conns": {},
        "conns_sum": 0,
        "sessions_sum": 0,
        "sessions_max": 0,
        "requests": {},
        "requests_total": 0,
        "requests_samples": 0,
        "job_starts": 0,
        "job_seconds": 0.0,
        "jobs_samples": 0,
    }


def _merge(into: dict[str, int], more: dict[str, int]) -> None:
    for k, v in more.items():
        into[k] = into.get(k, 0) + v


def add(doc: dict | None, s: Sample) -> dict:
    d = _empty() if doc is None else copy.deepcopy(doc)
    d["samples"] += 1
    _merge(d["missing"], {k: 1 for k in s.missing})
    if s.load_per_core is not None:
        d["load_per_core_sum"] += s.load_per_core
        d["load_per_core_max"] = max(d["load_per_core_max"], s.load_per_core)
    if s.conns is not None:
        _merge(d["conns"], s.conns)
        d["conns_sum"] += sum(s.conns.values())
    if s.sessions is not None:
        d["sessions_sum"] += s.sessions
        d["sessions_max"] = max(d["sessions_max"], s.sessions)
    if s.requests is not None:
        _merge(d["requests"], s.requests)
        d["requests_total"] += sum(s.requests.values())
        d["requests_samples"] += 1
    if s.job_starts is not None:
        d["job_starts"] += s.job_starts
    if s.job_seconds is not None:
        d["job_seconds"] += s.job_seconds
        d["jobs_samples"] += 1
    return d
