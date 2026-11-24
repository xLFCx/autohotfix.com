# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`kill` and `pause` subcommands: logged operator controls (decisions 0033, 0034).

Exit 0 ok, 2 refused or could not run (bad input, a state DB that is not ours, a control
row that cannot be read, nothing to clear or release). A refusal writes no row.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from autohotfix._cli_args import one_line
from autohotfix._ids import HOST_ID_RE
from autohotfix.config.model import Config
from autohotfix.state import controls as c
from autohotfix.state.store import Store

_FOR_RE = re.compile(r"^([0-9]{1,4})([hd])$")
_MIN, _MAX = timedelta(hours=1), timedelta(days=7)


def duration(value: str) -> timedelta:
    """`<N>h` or `<N>d`, 1 h <= D <= 7 d (decision 0033)."""
    m = _FOR_RE.match(value)
    if m is None:
        raise argparse.ArgumentTypeError(f"--for must look like 12h or 2d, got {value!r}")
    d = timedelta(hours=int(m[1])) if m[2] == "h" else timedelta(days=int(m[1]))
    if not _MIN <= d <= _MAX:
        raise argparse.ArgumentTypeError("--for must be between 1h and 7d (decision 0033)")
    return d


def host_id(value: str) -> str:
    if not HOST_ID_RE.match(value):
        raise argparse.ArgumentTypeError(f"bad --host {value!r}")
    return value


def add_parsers(sub, parser_class) -> None:
    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--state", required=True, type=Path)
        p.add_argument("--by", type=one_line, default=None, help="who (0011)")
        p.add_argument("--reason", type=one_line, default=None, help="why (0011)")

    kill = sub.add_parser("kill", help="the kill switch (decision 0034)")
    ksub = kill.add_subparsers(dest="action", required=True, parser_class=parser_class)
    for name in ("status", "set", "clear"):
        common(ksub.add_parser(name))
    pause = sub.add_parser("pause", help="per-host pause with expiry (decision 0033)")
    psub = pause.add_subparsers(dest="action", required=True, parser_class=parser_class)
    for name in ("list", "set", "release"):
        p = psub.add_parser(name)
        common(p)
        p.add_argument("--host", type=host_id, default=None)
        if name == "set":
            p.add_argument("--for", dest="for_", type=duration, default=None)


def _need(a: argparse.Namespace) -> str:
    missing = [f"--{k}" for k in ("by", "reason") if getattr(a, k) is None]
    if a.cmd == "pause" and a.host is None:
        missing.append("--host")
    if a.cmd == "pause" and a.action == "set" and a.for_ is None:
        missing.append("--for")
    return f"{a.cmd} {a.action} needs {', '.join(missing)}" if missing else ""


def _flag_json(f: c.Flag | None) -> dict:
    if f is None:
        return {"set": False, "since": None, "by": None, "reason": None}
    return {"set": True, "since": f.since, "by": f.by, "reason": f.reason}


def _apply(a: argparse.Namespace, store: Store, now: datetime) -> tuple[int, object]:
    who = {"by": a.by, "reason": a.reason}
    if a.cmd == "kill":
        flag = c.kill_switch(store)
        if a.action == "status":
            return 0, _flag_json(flag)
        if (a.action == "set") == (flag is not None):
            return 2, f"kill switch is already {'set' if flag else 'clear'}"
        store.ledger_append(c.KILL_SET if a.action == "set" else c.KILL_CLEAR, None, who)
        return 0, _flag_json(c.kill_switch(store))
    open_ = c.pauses(store, now)
    if a.action == "list":
        return 0, [
            {"host": p.host, "until": p.until.isoformat(), "by": p.by, "reason": p.reason}
            for p in open_.values()
        ]
    if a.action == "set":
        until = (now + a.for_).astimezone(UTC).isoformat()
        store.ledger_append(c.PAUSE, a.host, who | {"until": until})
        return 0, {"host": a.host, "until": until}
    if a.host not in open_:
        return 2, f"no open pause for host {a.host!r}"
    store.ledger_append(c.PAUSE_RELEASE, a.host, who)
    return 0, {"released": a.host, "until": open_[a.host].until.isoformat()}


def run_control(a: argparse.Namespace, now: datetime, check_state) -> int:
    """`check_state` is cli._check_state: the same bootstrapped-DB gate `lane` uses."""
    read_only = a.action in ("status", "list")
    if not read_only and (bad := _need(a)):
        sys.stderr.write(f"autohotfix: {bad} (decision 0011)\n")
        return 2
    if bad := check_state(a.state):
        sys.stderr.write(f"autohotfix: {bad}\n")
        return 2
    try:
        store = Store(a.state)
        try:
            code, out = _apply(a, store, now)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - unreadable control or DB: do not write, no traceback
        sys.stderr.write(f"autohotfix: {type(e).__name__}: {e}\n")
        return 2
    if code:
        sys.stderr.write(f"autohotfix: {out}\n")
        return code
    sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
    return 0


def paused_reason(state: Path, cfg: Config, host: str, now: datetime) -> str:
    """The lane's pause check: config or ledger. Unreadable controls refuse (fail closed)."""
    try:
        store = Store(state)
        try:
            return c.paused(cfg, store, host, now)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - cannot prove there is no pause: do not run
        return f"cannot read host pauses: {type(e).__name__}: {e}"


def kill_record(state: Path) -> dict | None:
    """What a lane row carries while the kill switch is set (the lane does not refuse)."""
    try:
        store = Store(state)
        try:
            f = c.kill_switch(store)
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - say so rather than claim nothing is set
        return {"unreadable": f"{type(e).__name__}: {e}"}
    return None if f is None else {"by": f.by, "reason": f.reason, "since": f.since}
