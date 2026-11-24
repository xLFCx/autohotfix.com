# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Command line: run ONE lane change (`lane pip` / `lane npm`) for one tree on one host and
record it in the ledger; list and release host holds.

Apply mode runs the lane's change (`run_change(lane, ...)`: refusals, preview, install,
pickup, verify, rollback) and records a `change_started` row {host, tag, tree, lane}
immediately before the first write (if that append fails, nothing is written: did_not_run)
and a `change_<lane>` row at the end; preview mode (--plan-only) runs the lane's preview
only and records `lane_<lane>_plan`. A rollback that is not proven also appends a
`host_hold` row (decision 0026). Every lane run first checks for an open hold on the host
(the latest `host_hold` row with no later `host_hold_release` row, by ledger id) and exits 2
"host held since <ts>: <reason>" without creating a runner. Waivers (`--allow-new`,
`--allow-major`) need `--by` and `--reason` and are recorded in every row of the run as
`waivers` (decision 0011; `_cli_args`). `hold list` prints the open holds as JSON;
`hold release` records who released a hold and why (decision 0011).

Exit codes (decision 0021): 0 passed (or a successful --plan-only), 1 failed, 2 did_not_run.
Any problem with arguments, config, host state or an unexpected exception is did_not_run
(2) with the reason on stderr: a traceback exit 1 would read as "failed". run_change
never raises (it reports its own errors in its result); if it did, that is did_not_run.
--plan-only runs the lane preview (preview + registry + decide, never writes): exit 0 when
the preview ran and the verdict is apply/wait/refuse/hold (the verdict is in the JSON), 2 when
the verdict or the preview is did_not_run, 1 when the preview itself changed the target.
Stdout carries exactly one JSON object and nothing else.
After an apply whose outcome is not did_not_run (something may have been written), a failure
to serialise, record in the ledger or print the result exits 1 with the reason on stderr,
never 2 (decisions 0021, 0040). In preview mode such a failure is still 2. The same holds
when building the result fails after run_change returned: the ledger row then carries
its `outcome`, a `payload_error` and the salvaged rollback facts. The `host_hold` row is
written on its own before the change row, so no later failure can lose it.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from contextlib import ExitStack
from dataclasses import asdict
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from urllib.parse import quote

from autohotfix._cli_args import (
    add_waiver_args,
    npm_pkg,
    pip_pkg,
    tag_arg,
    waiver_error,
    waivers_of,
)
from autohotfix._cli_controls import add_parsers, kill_record, paused_reason, run_control
from autohotfix._cli_review import add_review_parsers, run_review
from autohotfix.config import ConfigError, load_live
from autohotfix.config.model import Host
from autohotfix.engine._rollback_flow import hold_reason
from autohotfix.engine.change import ChangeResult, run_change
from autohotfix.engine.decide import Row
from autohotfix.engine.record import record_hold, record_result, record_start
from autohotfix.lanes.npm import NPM_LANE
from autohotfix.lanes.pip import PIP_LANE
from autohotfix.lanes.protocol import Lane
from autohotfix.lanes.result import LaneResult
from autohotfix.registry import NPM_FETCH_MAX_BYTES, Fetcher, UrllibFetcher
from autohotfix.state.holds import RELEASE, open_holds
from autohotfix.state.lock import LockTimeout, host_lock
from autohotfix.state.store import Store
from autohotfix.target.runner import Runner, SshRunner

_EXIT = {"passed": 0, "failed": 1, "did_not_run": 2}
_LANES: dict[str, Lane] = {"pip": PIP_LANE, "npm": NPM_LANE}
_FETCH_CAP = {"npm": NPM_FETCH_MAX_BYTES}  # packuments are large; pip keeps the default


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # one line, exit 2 (never a traceback)
        sys.stderr.write(f"autohotfix: {message}\n")
        raise SystemExit(2)


def _make_runner(host: Host, key: Path, known_hosts: Path) -> Runner:
    return SshRunner(host, key, known_hosts)


def _make_fetcher(max_bytes: int | None = None) -> Fetcher:
    return UrllibFetcher() if max_bytes is None else UrllibFetcher(max_bytes=max_bytes)


def _now() -> datetime:
    return datetime.now(UTC)


def _sleep(s: float) -> None:
    time.sleep(s)


def _clock() -> float:
    return time.monotonic()


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog="autohotfix")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_Parser)
    lane = sub.add_parser("lane", help="run one lane row")
    lsub = lane.add_subparsers(dest="lane", required=True, parser_class=_Parser)
    for name in ("pip", "npm"):
        lp = lsub.add_parser(name, help=f"one {name} row for one tree")
        lp.add_argument("--config-dir", required=True, type=Path)
        lp.add_argument("--state", required=True, type=Path)
        lp.add_argument("--host", required=True)
        lp.add_argument("--tree", required=True)
        pkg = pip_pkg if name == "pip" else npm_pkg
        lp.add_argument("--pkg", required=True, action="append", type=pkg)
        lp.add_argument("--key", required=True, type=Path)
        lp.add_argument("--known-hosts", required=True, type=Path)
        lp.add_argument("--plan-only", action="store_true")
        lp.add_argument("--tag", default=None, type=tag_arg)
        add_waiver_args(lp)  # per run, with who and why (decision 0011)
    hold = sub.add_parser("hold", help="list or release host holds (decision 0026)")
    hsub = hold.add_subparsers(dest="hold", required=True, parser_class=_Parser)
    hl = hsub.add_parser("list", help="open holds as JSON")
    hl.add_argument("--state", required=True, type=Path)
    hr = hsub.add_parser("release", help="release an open hold, with who and why")
    hr.add_argument("--state", required=True, type=Path)
    hr.add_argument("--host", required=True)
    hr.add_argument("--by", required=True)
    hr.add_argument("--reason", required=True)
    add_parsers(sub, _Parser)
    add_review_parsers(sub, _Parser)
    return p


def _lane_payload(res: LaneResult) -> dict:
    d = res.decision
    return {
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


def _payload(res: LaneResult | ChangeResult) -> dict:
    if isinstance(res, LaneResult):
        return _lane_payload(res)
    base = _lane_payload(res.lane) if res.lane is not None else _refusal(res.refused or "")
    return base | {
        "outcome": res.outcome,
        "all_checks_ran": res.all_checks_ran,
        "pickups": [asdict(p) | {"unit": p.unit or None} for p in res.pickups],
        "rollback": res.rollback,
        "rollback_steps": [asdict(s) for s in res.rollback_steps],
        "refused": res.refused,
        "host_hold": res.host_hold,
    }


def _refusal(detail: str, kind: str = "lane_pip_plan") -> dict:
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


def _change_fn(lane: Lane):
    """The change entry point for ``lane`` (`run_change` looked up when called)."""
    return partial(run_change, lane)


def _run_lane(a: argparse.Namespace, lane: Lane) -> tuple[int, dict | None, str | None]:
    """Returns (exit, payload, error). payload None = nothing to record (no config, or a
    state DB that is not ours: never write a row into it)."""
    now = _now()
    try:
        _, cfg = load_live(a.config_dir)
    except ConfigError as e:
        return 2, None, f"config: {e}"
    kind = f"lane_{lane.kind}_plan" if a.plan_only else f"change_{lane.kind}"
    tag = a.tag or f"cli-{now:%Y%m%d%H%M%S}"
    hosts = [h for h in cfg.hosts if h.id == a.host]
    host = hosts[0] if hosts else None
    tree = next((t for t in host.trees if t.path == a.tree), None) if host else None
    held = _held(a.state, host.id) if host is not None else ""
    if host is None:
        why = f"unknown host {a.host!r}"
    elif held:
        why = held
    elif not host.approved:
        why = "host not approved"
    elif pause := paused_reason(a.state, cfg, host.id, now):
        why = pause  # config `paused_until` or a ledger pause (decision 0033)
    elif tree is None:
        why = f"unknown tree {a.tree!r} on host {host.id}"
    elif tree.kind != lane.kind or not tree.enabled:
        why = f"tree {tree.path} is not an enabled {lane.kind} tree"
    else:
        why = ""
    if why:
        return 2, _refusal(why, kind) | {"_kind": kind}, why
    assert host is not None and tree is not None
    row = Row(host.id, tree.path, tuple(a.pkg))
    waivers, rec = waivers_of(a)
    cap = _FETCH_CAP.get(lane.kind)
    try:
        runner = _make_runner(host, a.key, a.known_hosts)
        fetcher = _make_fetcher() if cap is None else _make_fetcher(cap)
        if a.plan_only:
            min_age = cfg.global_.min_release_age_h
            res = lane.preview(runner, tree, row, fetcher, now, min_age, waivers)
            payload = _payload(res) | {"mode": "preview", "tree": tree.path}
            d = res.decision
            if d is not None and d.verdict != "did_not_run" and res.outcome != "failed":
                code = 0  # the preview ran; wait/refuse/hold are verdicts, not failures
            else:
                code = _EXIT[res.outcome]
            payload["_kind"] = kind
            return code, payload, None
        else:
            res = _change_fn(lane)(
                runner, cfg, host, tree, row, fetcher, now, waivers, tag,
                sleep=_sleep, clock=_clock,
                on_write_start=lambda: _start(a.state, host.id, tag, tree.path, lane.kind, rec),
            )  # fmt: skip
    except Exception as e:  # noqa: BLE001 - never a traceback exit 1
        msg = f"{type(e).__name__}: {e}"
        return 2, _refusal(msg, kind) | {"_kind": kind}, msg
    try:
        payload = _payload(res) | {"mode": "apply", "tree": tree.path}
        payload["tag"] = tag
        if res.host_hold:
            why = hold_reason(res.rollback_steps)
            payload["hold_reason"] = why  # the change row is also a hold (state/holds.py)
            payload["_hold"] = {"host": host.id, "tag": tag, "reason": why}
    except Exception as e:  # noqa: BLE001 - the change returned: something may have been written
        broken = _broken_payload(res, kind, f"{type(e).__name__}: {e}", host.id, tag)
        return broken[0], broken[1] | {"tree": tree.path}, broken[2]
    payload["_kind"] = kind
    return _EXIT[payload["outcome"]], payload, None


def _start(state: Path, host_id: str, tag: str, tree: str, lane: str, w: dict) -> None:
    store = Store(state)
    try:
        record_start(store, host_id, tag, tree, lane, w)
    finally:
        store.close()


def _held(state: Path, host_id: str) -> str:
    """A refusal reason when the host has an open hold (or the holds cannot be read: fail
    closed), else ''."""
    try:
        store = Store(state)
        try:
            hold = open_holds(store).get(host_id)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - cannot prove there is no hold: do not run
        return f"cannot read host holds: {type(e).__name__}: {e}"
    if hold is None:
        return ""
    return f"host held since {hold.since}: {hold.reason}"


def _check_state(state: Path) -> str:
    """'' when ``state`` is a bootstrapped state DB, else a one-line refusal. A mistyped
    path must not become a fresh empty DB with no holds (it is never created here).

    The file is first opened READ-ONLY (final review I2): opening a Store on someone else's
    file would chmod it 600, create our tables and switch it to WAL before the refusal. Only
    a file with a `ledger` table that holds a `config_bootstrap` row is then opened as a
    Store. Any SQLite error on the read-only probe is a refusal."""
    if not state.is_file():
        return f"state DB {state} not found (wrong --state?)"
    try:
        con = sqlite3.connect(f"file:{quote(str(state.resolve()))}?mode=ro", uri=True)
        try:
            has_ledger = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ledger'"
            ).fetchone()
            boot = has_ledger is not None and (
                con.execute(
                    "SELECT 1 FROM ledger WHERE kind = 'config_bootstrap' LIMIT 1"
                ).fetchone()
                is not None
            )
        finally:
            con.close()
    except sqlite3.Error as e:
        return f"cannot read state DB {state}: {type(e).__name__}: {e}"
    if not boot:
        return f"state DB {state} has no config_bootstrap row (wrong --state?)"
    try:
        store = Store(state)
        try:
            boot = any(r.kind == "config_bootstrap" for r in store.ledger())
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - cannot read it: do not run
        return f"cannot read state DB {state}: {type(e).__name__}: {e}"
    if not boot:
        return f"state DB {state} has no config_bootstrap row (wrong --state?)"
    return ""


def _get(fn, default):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - best-effort salvage, each field on its own
        return default


def _broken_payload(
    res: object, kind: str, msg: str, host_id: str | None = None, tag: str | None = None
) -> tuple[int, dict, str]:
    """0021/0040: the change ran but its result could not be built. Record its own outcome
    with the error and salvage the rollback facts, each on its own (Task 2 carry-forward):
    install_sent and write_sent (assumed True when unreadable: they may have run), backups, before, and
    host_hold. Exit 1 unless the outcome is did_not_run (nothing was written)."""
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
        "all_checks_ran": _get(lambda: res.all_checks_ran, False) is True,  # type: ignore[attr-defined]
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
        why = _get(lambda: hold_reason(res.rollback_steps), "rollback not proven")  # type: ignore[attr-defined]
        payload["hold_reason"] = why
        payload["_hold"] = {"host": host_id, "tag": tag, "reason": why}
    return (2 if outcome == "did_not_run" else 1), payload, f"cannot build the result: {msg}"


def _hold_cmd(a: argparse.Namespace) -> int:
    """`hold list` / `hold release`. Exit 0 ok, 2 refused or could not run."""
    bad_state = _check_state(a.state)
    if bad_state:
        sys.stderr.write(f"autohotfix: {bad_state}\n")
        return 2
    if a.hold == "release":
        by, reason = a.by.strip(), a.reason.strip()
        if not by or not reason:
            sys.stderr.write("autohotfix: --by and --reason must not be empty (decision 0011)\n")
            return 2
    try:
        store = Store(a.state)
        try:
            holds = open_holds(store)
            if a.hold == "list":
                out = [
                    {"host": h.host, "since": h.since, "reason": h.reason, "tag": h.tag}
                    for h in holds.values()
                ]
            elif a.host not in holds:
                sys.stderr.write(f"autohotfix: no open hold for host {a.host!r}\n")
                return 2
            else:
                store.ledger_append(RELEASE, a.host, {"host": a.host, "by": by, "reason": reason})
                out = {"released": a.host, "since": holds[a.host].since}
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - never a traceback
        sys.stderr.write(f"autohotfix: {type(e).__name__}: {e}\n")
        return 2
    sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
    return 0


def _write_hold(state: Path, host_id: str, hold: dict) -> bool:
    return record_hold(lambda: Store(state), host_id, hold, _sleep)


def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    if a.cmd == "hold":
        return _hold_cmd(a)
    if a.cmd in ("kill", "pause"):
        return run_control(a, _now(), _check_state)
    if a.cmd in ("needs-human", "breaker"):
        return run_review(a, _now(), _check_state)
    lane = _LANES[a.lane]
    if waiver_error(a):  # 0011: before any runner call or ledger row
        sys.stderr.write(f"autohotfix: {waiver_error(a)}\n")
        return 2
    bad_state = _check_state(a.state)
    if bad_state:  # not our DB: no lock dir, no row
        sys.stderr.write(f"autohotfix: {bad_state}\n")
        return 2
    # decision 0032: one writer per host, from the hold check to the rows
    with ExitStack() as stack:
        try:
            stack.enter_context(host_lock(a.state, a.host, sleep=_sleep, clock=_clock))
        except LockTimeout:
            kind = f"lane_{lane.kind}_plan" if a.plan_only else f"change_{lane.kind}"
            why = f"host lock busy: another writer is running on {a.host} (decision 0032)"
            sys.stderr.write(f"autohotfix: {why}\n")
            return _finish(a, 2, _refusal(why, kind) | {"_kind": kind})
        except (OSError, ValueError) as e:  # cannot take the lock: do not write
            sys.stderr.write(f"autohotfix: host lock: {type(e).__name__}: {e}\n")
            return 2
        try:
            code, payload, err = _run_lane(a, lane)
        except Exception as e:  # noqa: BLE001
            sys.stderr.write(f"autohotfix: {type(e).__name__}: {e}\n")
            return 2
        if err:
            sys.stderr.write(f"autohotfix: {err}\n")
        return code if payload is None else _finish(a, code, payload)


def _finish(a: argparse.Namespace, code: int, payload: dict) -> int:
    """Record the result (and the hold row first), then print the JSON."""
    kind = payload.pop("_kind")
    payload["waivers"] = waivers_of(a)[1]  # 0011: every row of the run says who waived what
    if (kill := kill_record(a.state)) is not None:  # 0034: a lane runs, its row says it was set
        payload["kill_switch"] = kill
    hold = payload.pop("_hold", None)
    if hold is not None and not _write_hold(a.state, a.host, hold):
        code = code or 1
    # 0021/0040: once an apply may have written (outcome not did_not_run), a failure to
    # serialise, record or print the result is `failed` (1), never did_not_run (2).
    post = 1 if not a.plan_only and payload.get("outcome") != "did_not_run" else 2
    try:
        text = json.dumps(payload, sort_keys=True) + "\n"
    except (TypeError, ValueError) as e:
        sys.stderr.write(f"autohotfix: cannot serialise the result: {type(e).__name__}: {e}\n")
        return post
    try:
        store = Store(a.state)
        try:
            record_result(store, kind, a.host, payload)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"autohotfix: ledger write failed: {type(e).__name__}: {e}\n")
        code = post if code == 0 else code
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"autohotfix: cannot write the result: {type(e).__name__}: {e}\n")
        return post if code == 0 else code
    return code
