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
`hold release` records who released a hold and why (decision 0011). Apply mode reads the
package holds (decision 0081 r4) and refuses (exit 2) a named package that is held, whatever
the waivers, or any package hold it cannot read; the change refuses a change set that pulls
one in.
`run` (one scheduler pass over every approved host) lives in `_cli_run` / `engine/run.py`;
`reboot` (one host, a person) in `_cli_reboot`.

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
import os
import sys
import time
from contextlib import ExitStack
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from autohotfix import (
    _cli_appliance,
    _cli_board,
    _cli_discover,
    _cli_import,
    _cli_init,
    _cli_inventory,
    _cli_proposals,
)
from autohotfix import _cli_observe as _observe
from autohotfix._cli_args import (
    add_key_args,
    add_waiver_args,
    npm_pkg,
    pip_pkg,
    tag_arg,
    waiver_error,
    waivers_of,
    who_arg,
)
from autohotfix._cli_controls import add_parsers, kill_record, paused_reason, run_control
from autohotfix._cli_explain import add_explain_parser, run_explain
from autohotfix._cli_notify import add_notify_parser, run_notify
from autohotfix._cli_reboot import add_reboot_parser, run_reboot
from autohotfix._cli_revert import add_revert_parser, run_revert
from autohotfix._cli_review import add_review_parsers, run_review
from autohotfix._cli_run import add_run_parser, run_cmd
from autohotfix.actions import Who, hold_release
from autohotfix.config import ConfigError, load_live
from autohotfix.config.model import Host
from autohotfix.engine import _bad_release
from autohotfix.engine.change import run_change
from autohotfix.engine.decide import Row
from autohotfix.engine.payload import apply_payload
from autohotfix.engine.payload import broken_payload as _broken_payload
from autohotfix.engine.payload import payload as _payload
from autohotfix.engine.payload import refusal as _refusal
from autohotfix.engine.record import record_hold, record_result, record_start
from autohotfix.lanes.npm import NPM_LANE
from autohotfix.lanes.pip import PIP_LANE
from autohotfix.lanes.protocol import Lane
from autohotfix.registry import NPM_FETCH_MAX_BYTES, Fetcher, UrllibFetcher
from autohotfix.state import bad_releases as br
from autohotfix.state import pkg_holds as ph
from autohotfix.state.check import check_state as _check_state
from autohotfix.state.holds import open_holds
from autohotfix.state.lock import LockTimeout, host_lock
from autohotfix.state.store import Store
from autohotfix.target.keys import key_for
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
        add_key_args(lp)  # --key | --keys-dir (decision 0053 r5)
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
    hr.add_argument("--by", required=True, type=who_arg)
    hr.add_argument("--reason", required=True, type=who_arg)
    add_parsers(sub, _Parser)
    add_review_parsers(sub, _Parser)
    add_run_parser(sub, _Parser)
    add_explain_parser(sub, _Parser)
    add_revert_parser(sub, _Parser)  # decision 0027: a person only
    add_reboot_parser(sub, _Parser)  # decision 0049 rule 10: a person only
    _cli_init.add_parsers(sub, _Parser)  # a new appliance's state DB (C1); `pair` (0059)
    _cli_discover.add_parsers(sub, _Parser)
    _cli_import.add_parsers(sub, _Parser)
    _cli_proposals.add_parsers(sub, _Parser)
    _cli_inventory.add_parsers(sub, _Parser)
    _observe.add_parsers(sub, _Parser)  # decision 0056
    add_notify_parser(sub, _Parser)  # decision 0063
    _cli_board.add_parsers(sub, _Parser)  # decision 0067
    _cli_appliance.add_parsers(sub, _Parser)  # decision 0078
    return p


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
    tag = a.tag or f"cli-{now:%Y%m%d%H%M%S}-{os.getpid()}"  # M3: unique per process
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
    holds: dict = {}
    bad: dict = {}
    if not a.plan_only:  # decision 0081 r4: no waiver bypasses a package hold
        got = _pkg_holds(a.state, now)
        if isinstance(got, str):
            return 2, _refusal(got, kind) | {"_kind": kind}, got
        holds = got
        got_bad = _bad_releases(a.state)  # decision 0082: nor a bad release
        if isinstance(got_bad, str):
            return 2, _refusal(got_bad, kind) | {"_kind": kind}, got_bad
        bad = got_bad
        for name, version in row.named:
            if (b := br.held(bad, lane.kind, name, version)) is not None:
                why = (
                    f"{ph.normalize(lane.kind, name)} {version} is held: {br.why(b)}; release "
                    "the bad release to install it (no waiver bypasses it, decision 0082)"
                )
                return 2, _refusal(why, kind) | {"_kind": kind}, why
        for name, _ in row.named:
            if (h := ph.held(holds, host.id, tree.path, lane.kind, name)) is not None:
                why = (
                    f"package {ph.normalize(lane.kind, name)} is held: {ph.why(h)}; release "
                    "the package hold to install it (no waiver bypasses it, decision 0081)"
                )
                return 2, _refusal(why, kind) | {"_kind": kind}, why
    waivers, rec = waivers_of(a)
    cap = _FETCH_CAP.get(lane.kind)
    try:
        runner = _make_runner(host, key_for(host, a.key, a.keys_dir), a.known_hosts)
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
                pkg_holds=holds, bad_releases=bad,
            )  # fmt: skip
    except Exception as e:  # noqa: BLE001 - never a traceback exit 1
        msg = f"{type(e).__name__}: {e}"
        return 2, _refusal(msg, kind) | {"_kind": kind}, msg
    try:
        payload = apply_payload(res, tree.path, tag, host.id, build=_payload)
    except Exception as e:  # noqa: BLE001 - the change returned: something may have been written
        broken = _broken_payload(res, kind, f"{type(e).__name__}: {e}", host.id, tag)
        return broken[0], broken[1] | {"tree": tree.path}, broken[2]
    payload["_kind"] = kind
    _record_bad(a.state, host.id, tree.path, lane.kind, res, tag, payload)
    return _EXIT[payload["outcome"]], payload, None


def _record_bad(state: Path, host_id: str, tree: str, kind: str, res, tag: str, payload: dict):
    """Decision 0082: the change's new versions as bad releases when its rollback says so,
    listed in the change row's `bad_releases`; a failure to record is said in the row."""
    try:
        store = Store(state)
        try:
            written, several = _bad_release.record(store, host_id, tree, kind, res, tag)
            if written:
                payload["bad_releases"] = written
            if several:  # several packages moved together: none is marked (decision 0082)
                payload["bad_releases_skipped"] = several
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - the change row still follows; never silent
        payload["bad_releases_error"] = f"{type(e).__name__}: {e}"
        sys.stderr.write(f"autohotfix: bad release not recorded: {type(e).__name__}: {e}\n")


def _start(state: Path, host_id: str, tag: str, tree: str, lane: str, w: dict) -> None:
    store = Store(state)
    try:
        record_start(store, host_id, tag, tree, lane, w)
    finally:
        store.close()


def _pkg_holds(state: Path, now: datetime) -> dict | str:
    """The open package holds, or the refusal when they cannot be read (fail closed, 0021)."""
    try:
        store = Store(state)
        try:
            return ph.open_pkg_holds(store, now)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is held: do not run
        return f"cannot read package holds: {type(e).__name__}: {e}"


def _bad_releases(state: Path) -> dict | str:
    """The open bad releases, or the refusal when they cannot be read (fail closed, 0021)."""
    try:
        store = Store(state)
        try:
            return br.open_bad_releases(store)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is held: do not run
        return f"cannot read bad releases: {type(e).__name__}: {e}"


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
            if a.hold == "list":
                out = [
                    {"host": h.host, "since": h.since, "reason": h.reason, "tag": h.tag}
                    for h in open_holds(store).values()
                ]
            elif (r := hold_release(store, a.host, Who(by, reason), None)).code:
                sys.stderr.write(f"autohotfix: {r.out}\n")
                return 2
            else:
                out = r.out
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
    if a.cmd in ("kill", "pause", "pkg-hold", "bad-release"):
        return run_control(a, _now(), _check_state)
    if a.cmd in ("needs-human", "breaker"):
        return run_review(a, _now(), _check_state)
    if a.cmd == "run":
        return run_cmd(a)
    if a.cmd == "explain":
        return run_explain(a, _now(), _check_state)
    if a.cmd == "notify":
        return run_notify(a, _now, _check_state)
    if a.cmd == "revert":
        return run_revert(a, _check_state)
    if a.cmd == "reboot":
        return run_reboot(a, _check_state)
    if a.cmd in ("init", "pair"):
        return _cli_init.run(a)
    if a.cmd in ("discover", "discovered"):
        return _cli_discover.run(a)
    if a.cmd == "import":
        return _cli_import.run(a)
    if a.cmd == "proposals":
        return _cli_proposals.run(a)
    if a.cmd == "inventory":
        return _cli_inventory.run(a)
    if a.cmd == "observe":
        return _observe.run(a)
    if a.cmd == "board":
        return _cli_board.run(a)
    if a.cmd == "appliance":
        return _cli_appliance.run(a)
    lane = _LANES[a.lane]
    if waiver_error(a):  # 0011: before any runner call or ledger row
        sys.stderr.write(f"autohotfix: {waiver_error(a)}\n")
        return 2
    bad_state = _check_state(a.state, a.config_dir)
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
