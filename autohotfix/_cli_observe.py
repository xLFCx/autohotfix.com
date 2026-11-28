# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix observe sample | start | status` (decision 0056).

- ``sample``: one pass over every host in the live config (`observe.sample`). Prints one line
  per host, ``<id> <outcome>[: <why>]``. Exit 0 when every host was sampled or skipped for a
  reason, 2 when any host was did_not_run or on a usage or state error. Run it every 5
  minutes (cron until the image ships its timer).
- ``start --host H [--hours N] --by WHO``: starts H's observation period now (N 1-720,
  default 48); a ledger row records who.
- ``status [--host H] [--json]``: per host the period start and end, samples got and
  expected (5-minute slots elapsed in the period so far, capped at its length), coverage %,
  the last sample, the last error, ``complete: yes|no`` (the period has ended) and the last
  propose refusal (the newest ``observe_propose`` ledger row whose outcome is refused).

- ``propose [--host H]``: window proposals from each finished period (decision 0057). One line
  per host, ``<id> proposed|equal|refused[ (proposal N)]: <why>``, and one ``observe_propose``
  ledger row per host. Exit 0 when every host was proposed or equal, 2 when any was refused
  or did not run.

Never a traceback, and never command output: errors are fixed strings (0044, 0056 r3).
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from autohotfix._cli_args import add_key_args, one_line
from autohotfix.config.load import ConfigError
from autohotfix.config.model import Config, Host
from autohotfix.config.write import load_live
from autohotfix.observe.propose import propose_host
from autohotfix.observe.sample import sample_all
from autohotfix.state import observe
from autohotfix.state.check import check_state
from autohotfix.state.store import Store
from autohotfix.target.runner import Runner, SshRunner

PROPOSE_KIND = "observe_propose"  # written by `observe propose` (decision 0057)
SLOT = timedelta(minutes=5)


def add_parsers(sub, parser_class) -> None:
    p = sub.add_parser("observe", help="sample hosts' load and traffic (decision 0056)")
    ps = p.add_subparsers(dest="observe_cmd", required=True, parser_class=parser_class)
    sp = ps.add_parser("sample", help="sample every host once (every 5 minutes)")
    _common(sp)
    add_key_args(sp)  # --key | --keys-dir, as run and inventory (decision 0053 r5)
    sp.add_argument("--known-hosts", required=True, type=Path)
    st = ps.add_parser("start", help="start a host's observation period now")
    _common(st)
    st.add_argument("--host", required=True)
    st.add_argument("--hours", type=int, default=observe.DEFAULT_HOURS)
    st.add_argument("--by", required=True, type=one_line)
    pp = ps.add_parser("propose", help="propose windows from a finished observation period")
    _common(pp)
    pp.add_argument("--host", default=None)
    ss = ps.add_parser("status", help="observation coverage per host")
    _common(ss)
    ss.add_argument("--host", default=None)
    ss.add_argument("--json", action="store_true")


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--config-dir", required=True, type=Path)


def _now() -> datetime:
    return datetime.now(UTC)


def _make_runner(host: Host, key: Path, known_hosts: Path) -> Runner:
    return SshRunner(host, key, known_hosts)


def _fail(msg: str) -> int:
    sys.stderr.write(f"autohotfix: {msg}\n")
    return 2


def _sample(store: Store, cfg: Config, a: argparse.Namespace) -> int:
    def make(host: Host, key: Path) -> Runner:
        return _make_runner(host, key, a.known_hosts)

    results = sample_all(cfg, store, make, (a.key, a.keys_dir), _now)
    for r in results:
        sys.stdout.write(f"{r.host_id} {r.outcome}{': ' + r.why if r.why else ''}\n")
    return 2 if any(r.outcome == "did_not_run" for r in results) else 0


def _start(store: Store, cfg: Config, a: argparse.Namespace) -> int:
    if a.host not in {h.id for h in cfg.hosts}:
        return _fail(f"unknown host: {a.host}")
    observe.start(store, a.host, a.hours, _now(), a.by)
    sys.stdout.write(f"{a.host} observation started for {a.hours} h\n")
    return 0


def _iso(t: datetime | None) -> str | None:
    return None if t is None else t.astimezone(UTC).isoformat(timespec="seconds")


def _refusal(store: Store, host_id: str) -> str | None:
    for row in reversed(store.ledger(host_id)):
        p = row.payload if isinstance(row.payload, dict) else {}
        if row.kind == PROPOSE_KIND and p.get("outcome") == "refused":
            why = p.get("why")
            return why if isinstance(why, str) else ""
    return None


def host_status(store: Store, host_id: str, now: datetime) -> dict:
    st = observe.host_state(store, host_id)
    start = st.period_start if st else None
    hours = st.period_hours if st else observe.DEFAULT_HOURS
    end = start + timedelta(hours=hours) if start else None
    got = expected = 0
    if start is not None and end is not None:
        upto = min(now, end)
        expected = max(0, min(int((upto - start) / SLOT), hours * 12))
        got = sum(d.get("samples", 0) for h, d in observe.hours(store, host_id, start) if h < end)
    return {
        "host": host_id,
        "period_start": _iso(start),
        "period_end": _iso(end),
        "got": got,
        "expected": expected,
        "coverage": round(100 * got / expected) if expected else None,
        "last_sample": _iso(st.last_at) if st else None,
        "last_error": st.last_error if st else None,
        "complete": end is not None and now >= end,
        "last_propose_refusal": _refusal(store, host_id),
    }


def _text(r: dict) -> str:
    cov = "-" if r["coverage"] is None else f"{r['coverage']}%"
    return (
        f"{r['host']}: period {r['period_start'] or '-'} .. {r['period_end'] or '-'}, "
        f"samples {r['got']}/{r['expected']} ({cov}), complete: "
        f"{'yes' if r['complete'] else 'no'}\n"
        f"  last sample: {r['last_sample'] or '-'}; last error: {r['last_error'] or '-'}\n"
        f"  last propose refusal: {r['last_propose_refusal'] or '-'}\n"
    )


def _status(store: Store, cfg: Config, a: argparse.Namespace) -> int:
    ids = sorted(h.id for h in cfg.hosts)
    if a.host is not None:
        if a.host not in ids:
            return _fail(f"unknown host: {a.host}")
        ids = [a.host]
    now = _now()
    rows = [host_status(store, h, now) for h in ids]
    if a.json:
        sys.stdout.write(json.dumps(rows, sort_keys=True) + "\n")
    else:
        sys.stdout.write("".join(_text(r) for r in rows))
    return 0


def _propose(store: Store, cfg: Config, a: argparse.Namespace) -> int:
    hosts = sorted(cfg.hosts, key=lambda h: h.id)
    if a.host is not None:
        if a.host not in {h.id for h in hosts}:
            return _fail(f"unknown host: {a.host}")
        hosts = [h for h in hosts if h.id == a.host]
    now, bad = _now(), False
    for h in hosts:
        try:
            r = propose_host(store, cfg, cfg.version, h, now)
        except Exception as e:  # noqa: BLE001 - by type only (0044)
            sys.stdout.write(f"{h.id} did_not_run: {type(e).__name__}\n")
            bad = True
            continue
        extra = f" (proposal {r.proposal_id})" if r.proposal_id is not None else ""
        sys.stdout.write(f"{h.id} {r.outcome}{extra}: {r.why}\n")
        bad |= r.outcome == "refused"
    return 2 if bad else 0


_CMDS = {"sample": _sample, "start": _start, "status": _status, "propose": _propose}


def run(a: argparse.Namespace) -> int:
    if a.observe_cmd == "start" and not 1 <= a.hours <= 720:
        return _fail("hours must be 1-720 (decision 0056 r1)")
    if bad := check_state(a.state, a.config_dir):
        return _fail(bad)
    try:
        _, cfg = load_live(a.config_dir)
    except ConfigError as e:
        return _fail(f"config: {e}")
    try:
        store = Store(a.state)
    except Exception as e:  # noqa: BLE001
        return _fail(f"{type(e).__name__}: {e}")
    try:
        return _CMDS[a.observe_cmd](store, cfg, a)
    except Exception as e:  # noqa: BLE001 - one line, by type: frames may hold host output
        return _fail(f"observe {a.observe_cmd} failed ({type(e).__name__})")
    finally:
        store.close()
