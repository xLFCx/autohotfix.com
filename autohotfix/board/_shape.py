# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Shape checks shared by the board pages, run inside the guarded read (decisions 0021, 0068 r6).

A source that is not shaped as the engine writes it cannot be told: the caller turns the
ValueError or TypeError into "cannot tell" (503), never a page that shows it as it is."""

from __future__ import annotations

from autohotfix.views.pages import STATUSES

DNR = "did_not_run"
OUTCOMES = ("passed", "failed", DNR)


def check_outcome(outcome: object) -> None:
    """One of the three outcomes (decision 0021), else the row cannot be told."""
    if outcome not in OUTCOMES:
        raise ValueError("a run outcome is not passed, failed or did_not_run")


def check_last_run(last: dict | None) -> None:
    """The newest summary's outcome and reason, as Home and Hosts both read it (0068 r6)."""
    if last is None:
        return
    if not all(isinstance(last.get(k), str) for k in ("outcome", "reason")):
        raise TypeError("the last run summary has no outcome or reason")
    check_outcome(last["outcome"])


def check_rows(rows: list[dict]) -> None:
    """A summary row's vulns and unfixed are lists of str (either may be absent: an older
    summary has no `unfixed`, read as [], decision 0081), its when a str; summary_rows
    checks the rest."""
    for r in rows:
        if r["status"] not in STATUSES:
            raise ValueError("a summary row has a status the engine does not write")
        for k in ("vulns", "unfixed"):
            v = r.get(k)
            if v is not None and not (isinstance(v, list) and all(isinstance(x, str) for x in v)):
                raise TypeError(f"a summary row's {k} is not a list of strings")
        if r.get("when") is not None and not isinstance(r["when"], str):
            raise TypeError("a summary row's when is not a string")
