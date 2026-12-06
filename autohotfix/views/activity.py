# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Activity page's data (decision 0081 r1): what each appliance job is doing now, and the
job logs and ledger events merged into one log, newest first.

Now, per job (`sample`, `notify`, `run`, `patch`), from its running marker and status file:
- a marker whose pid exists is `running` since the marker's start (for `run`, with its progress:
  host, lane, since); a pid the board may not signal (root's patch) exists too;
- a marker whose pid is gone is `ended without a result`: the job was killed, it is never shown
  running (0021);
- no marker: `waiting` when the status says so (no config yet), else `idle`;
- a marker or status file that cannot be read or makes no sense is `cannot tell` naming the file.
The last result is the status file's outcome and time; `next_due` is the fixed schedule's next
start after now (the image's crontabs: sample */5, notify */15, run :07/:22/:37/:52, patch 03:40
UTC).

Log: each job log's newest lines (`joblog.read_lines`) and the newest ledger rows
(`Store.ledger_recent`, `events.event_line`). A job's lines are grouped by their `<ended> <job>`
prefix into one entry per run, the header first and its output in the order written; entries of
all sources are merged newest first and the whole is cut to the asked number of lines. A source
that cannot be read is named, `cannot read <source>: <ExceptionType>`, and the others still
show (0021). On an install that is not the appliance image there are no job files: only events.
"""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from autohotfix.appliance import joblog, layout, rootio
from autohotfix.views.events import SOURCE as EVENTS
from autohotfix.views.events import Line, event_line

__all__ = ["DEFAULT_LINES", "JOBS", "LINES", "SOURCES", "JobNow", "Line", "layout_of", "log",
           "next_due", "now"]  # fmt: skip

JOBS = ("sample", "notify", "run", "patch")
SOURCES = ("run", "sample", "notify", "patch", EVENTS)
LINES = (5, 10, 25, 50, 100, 200)
DEFAULT_LINES = 25
FOLLOW_S = 10
PID_MAX = 1 << 22  # the kernel's highest pid_max
State = Literal["running", "idle", "waiting", "ended without a result", "cannot tell"]
_STATUS_CAP = 64 * 1024
# minute-of-hour starts; patch is daily at 03:40 UTC
_MINUTES = {"sample": tuple(range(0, 60, 5)), "notify": (0, 15, 30, 45), "run": (7, 22, 37, 52)}
_PATCH_AT = (3, 40)


@dataclass(frozen=True)
class JobNow:
    job: str
    state: State
    since: str
    last_outcome: str
    last_at: str
    next_due: str
    detail: str


class _Bad(Exception):
    """A marker, status or progress file that cannot be read or makes no sense."""


def layout_of(status: Path | None):
    """The appliance layout whose patch status file is `status` (the board's
    `--appliance-status`), or None: not the appliance image."""
    if status is None:
        return None
    p = Path(status)
    want = layout.PATCH_STATUS.relative_to("/").parts
    if len(p.parts) <= len(want) or p.parts[-len(want) :] != want:
        return None
    return layout.under(Path(*p.parts[: -len(want)]))


def next_due(job: str, now: datetime) -> str:
    """The schedule's next start strictly after `now`, ISO 8601 UTC to the minute."""
    t = now.astimezone(UTC).replace(second=0, microsecond=0) + timedelta(minutes=1)
    for _ in range(24 * 60 + 1):
        if (job == "patch" and (t.hour, t.minute) == _PATCH_AT) or t.minute in _MINUTES.get(
            job, ()
        ):
            return t.isoformat()
        t += timedelta(minutes=1)
    raise ValueError(f"unknown job {job!r}")


def _read(path: Path) -> bytes | None:
    try:
        return rootio.read_file(path, _STATUS_CAP)
    except rootio.Unreadable as e:
        raise _Bad(e.reason) from None


def _paths(L, job: str) -> tuple[Path, Path]:
    """(running marker, status file)."""
    if job == "patch":
        return Path(L.ROOT_STATUS) / "running-patch.json", Path(L.PATCH_STATUS)
    return Path(L.STATUS_DIR) / f"running-{job}.json", Path(L.STATUS_DIR) / f"job-{job}.json"


def _status(path: Path) -> dict | None:
    doc = joblog.parse_status(_read(path))
    if doc == "bad":
        raise _Bad(f"{path.name} unreadable: not a job status")
    return doc  # type: ignore[return-value]


def _marker(path: Path) -> dict | None:
    b = _read(path)
    if b is None:
        return None
    try:
        doc = json.loads(b.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise _Bad(f"{path.name} unreadable: not JSON") from None
    pid = doc.get("pid") if isinstance(doc, dict) else None
    if (
        not isinstance(pid, int)
        or isinstance(pid, bool)
        or not 0 < pid <= PID_MAX
        or not isinstance(doc.get("started"), str)
    ):
        raise _Bad(f"{path.name} unreadable: no pid and start")
    return doc


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:  # another user's process (root's patch, seen by the board)
        return True
    return True


def _progress(L) -> str:
    try:
        b = _read(Path(L.RUN_PROGRESS))
    except _Bad as e:
        return f"progress: {e}"
    if b is None:
        return ""
    try:
        doc = json.loads(b.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return "progress unreadable"
    if not isinstance(doc, dict) or not all(isinstance(doc.get(k), str)
                                            for k in ("host", "lane", "at")):  # fmt: skip
        return "progress unreadable"
    step = "starting" if doc["lane"] == "start" else f"lane {doc['lane']}"
    return f"host {doc['host']}, {step} since {doc['at']}"


def _last(doc: dict | None) -> tuple[str, str, str]:
    """(outcome, at, reason) of a status doc."""
    if doc is None:
        return "not run yet", "", ""
    at, why = doc.get("at"), doc.get("reason")
    return (doc["outcome"], at if isinstance(at, str) else "",
            why if isinstance(why, str) else "")  # fmt: skip


def _job(L, job: str, now_: datetime) -> JobNow:
    due = next_due(job, now_)
    marker_path, status_path = _paths(L, job)
    try:
        status = _status(status_path)
        outcome, at, why = _last(status)
    except _Bad as e:
        status, outcome, at, why = None, "cannot tell", "", str(e)
    try:
        marker = _marker(marker_path)
    except _Bad as e:
        return JobNow(job, "cannot tell", "", outcome, at, due, str(e))
    if marker is not None:
        since = marker["started"]
        if not _alive(marker["pid"]):
            return JobNow(job, "ended without a result", since, outcome, at, due,
                          "the job's process is gone without writing a result")  # fmt: skip
        return JobNow(job, "running", since, outcome, at, due, _progress(L) if job == "run" else "")
    if outcome == "cannot tell":
        return JobNow(job, "cannot tell", "", outcome, at, due, why)
    if outcome == "waiting":
        return JobNow(job, "waiting", "", outcome, at, due, why)
    return JobNow(job, "idle", "", outcome, at, due, why)


def now(L, now: datetime) -> list[JobNow]:
    """One row per job, in JOBS order; [] when `L` is None (not the appliance image)."""
    if L is None:
        return []
    return [_job(L, j, now) for j in JOBS]


def _split(raw: str, source: str) -> tuple[str, Line]:
    """(the `<ended> <job>` prefix, the line)."""
    parts = raw.split(" ", 2)
    if len(parts) < 3:
        return raw, Line("", source, raw, None)
    return f"{parts[0]} {parts[1]}", Line(parts[0], source, parts[2], None)


def _entries(raw: list[str], source: str) -> list[list[Line]]:
    """Newest-first log lines grouped by prefix, each group in the order written (header first)."""
    out: list[list[Line]] = []
    key = None
    for r in raw:
        k, line = _split(r, source)
        if out and k == key:
            out[-1].append(line)
        else:
            out.append([line])
            key = k
    return [list(reversed(g)) for g in out]


def _log_path(L, source: str) -> Path:
    return Path(L.PATCH_LOG) if source == "patch" else Path(L.JOB_LOG_DIR) / f"{source}.log"


def log(store, L, sources: set[str], n: int) -> tuple[list[Line], list[str]]:
    """The newest `n` lines of `sources`, merged newest first, and the sources that could not be
    read (`cannot read <source>: <ExceptionType>`). Job sources need `L` (else they are not
    read: not the appliance image)."""
    entries: list[list[Line]] = []
    problems: list[str] = []
    for src in SOURCES:
        if src not in sources:
            continue
        if src == EVENTS:
            if store is None:
                continue
            try:
                rows = store.ledger_recent(n)
                got = [[ln] for r in rows if (ln := event_line(r)) is not None]
            except (sqlite3.Error, ValueError, TypeError, RecursionError) as e:
                problems.append(f"cannot read {src}: {type(e).__name__}")
                continue
            entries.extend(got)
            continue
        if L is None:
            continue
        try:
            raw = joblog.read_lines(_log_path(L, src), n)
        except OSError as e:
            problems.append(f"cannot read {src}: {type(e).__name__}")
            continue
        entries.extend(_entries(raw, src))
    entries.sort(key=lambda g: g[0].at, reverse=True)  # stable: a source's own order is kept
    return [ln for g in entries for ln in g][: max(n, 0)], problems
