# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board's observe actions (decision 0076 r4, r5), dispatched by `_act` beside the proposal
actions: `observe_start`, `observe_propose` and `observe_propose_all`.

`_act` has already checked the fields (`hours` is `^[1-9][0-9]{0,2}$` and 1-720; a host not in
the config is 400), the config and the writable state, and holds the store under its lock.
Here: the library call the CLI makes (`observe.start`, `propose_host`; neither is widened),
which writes its own ledger row, then one `board_observe_start` / `board_observe_propose` row
with who and why (0069 r3) and `via: "board"`. A failure of that last row keeps the outcome and
says so. Messages carry host ids, counts and propose's fixed texts only; `_act` redacts them.

- `observe_propose` runs that host, finished or not, as `observe propose --host` does.
- `observe_propose_all` runs only the hosts whose period has ended (`host_status` complete), in
  config order, so one click never writes a refusal row for every unfinished host. With none it
  is refused and nothing is written. An exception in one host is that host's `did not run`
  (its type only, 0044); the others still run.
"""

from __future__ import annotations

from datetime import datetime

from autohotfix import actions
from autohotfix.observe.propose import propose_host
from autohotfix.state import observe
from autohotfix.views.observation import host_status

NAMES = ("observe_start", "observe_propose", "observe_propose_all")
NONE_FINISHED = "no finished observation period"


def _row(store, kind: str, host: str | None, payload: dict) -> None:
    store.ledger_append(kind, host, payload)


def _board_row(store, kind: str, host: str | None, payload: dict) -> str:
    """'' once the board row is written, else a suffix: the library's rows stand (0021)."""
    from autohotfix.board import _act  # _act imports this module

    try:
        _row(store, kind, host, payload)
    except Exception as e:  # noqa: BLE001 - the type only, never a value
        return f" (the {kind} row was not written: {_act._why(e)})"
    return ""


def _start(f: dict[str, str], store, who, now: datetime) -> actions.Result:
    host, hours = f["host"], int(f["hours"])
    observe.start(store, host, hours, now, who.by)
    row = {"host": host, "hours": hours, "by": who.by, "reason": who.reason, "via": "board"}
    tail = _board_row(store, "board_observe_start", host, row)
    return actions.Result(0, f"observation of {host} started for {hours} h{tail}")


def _finished(store, cfg, now: datetime) -> list[tuple]:
    """(host, None) per finished host in config order; (host, the exception) when the host's
    status cannot be read, so it reads as `did not run` instead of silently skipped."""
    out: list[tuple] = []
    for h in cfg.hosts:
        try:
            if host_status(store, h.id, now)["complete"]:
                out.append((h, None))
        except Exception as e:  # noqa: BLE001 - that host only, by type
            out.append((h, e))
    return out


def _propose(name: str, f: dict[str, str], store, cfg, who, now: datetime) -> actions.Result:
    if name == "observe_propose":
        todo = [(h, None) for h in cfg.hosts if h.id == f["host"]]
    else:
        todo = _finished(store, cfg, now)
        if not todo:
            return actions.Result(2, NONE_FINISHED)
    parts: list[str] = []
    outcomes: list[str] = []
    pids: list[int | None] = []
    for h, err in todo:
        if err is None:
            try:
                r = propose_host(store, cfg, cfg.version, h, now)
            except Exception as e:  # noqa: BLE001 - by type only (0044); the others still run
                err = e
        if err is not None:
            parts.append(f"{h.id} did not run ({type(err).__name__})")
            outcomes.append("did_not_run")
            pids.append(None)
            continue
        outcomes.append(r.outcome)
        pids.append(r.proposal_id)
        if r.outcome == "proposed":
            parts.append(f"{h.id} proposed (#{r.proposal_id})")
        elif r.outcome == "equal":
            parts.append(f"{h.id} equal")
        else:
            parts.append(f"{h.id} refused: {r.why}")
    row = {"hosts": [h.id for h, _ in todo], "outcomes": outcomes, "proposal_ids": pids,
           "by": who.by, "reason": who.reason, "via": "board"}  # fmt: skip
    tail = _board_row(store, "board_observe_propose", None, row)
    return actions.Result(0, "; ".join(parts) + tail)


def call(name: str, f: dict[str, str], store, cfg, who, now: datetime) -> actions.Result:
    """The library call of `name` and its board row: code 0 with the message tail in `out`,
    code 2 a refusal that wrote nothing."""
    if name == "observe_start":
        return _start(f, store, who, now)
    return _propose(name, f, store, cfg, who, now)


def outcome(r: actions.Result) -> tuple[str, str]:
    """(outcome, message) of a returned observe action."""
    if r.code == 0:
        return "done", f"done: {r.out}"
    return "refused", f"refused: {r.out}"
