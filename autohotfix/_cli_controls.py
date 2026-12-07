# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`kill`, `pause`, `pkg-hold` and `bad-release` subcommands: logged operator controls
(decisions 0033, 0034, 0081, 0082).

Exit 0 ok, 2 refused or could not run (bad input, a state DB that is not ours, a control
row that cannot be read, nothing to clear or release). A refusal writes no row.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

from autohotfix import actions
from autohotfix._cli_args import one_line
from autohotfix._ids import HOST_ID_RE
from autohotfix.config import load_live
from autohotfix.config.model import Config
from autohotfix.state import controls as c
from autohotfix.state import pkg_holds as ph
from autohotfix.state.store import Store
from autohotfix.views.explain import pause_list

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
    if not HOST_ID_RE.fullmatch(value):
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
        # decision 0045: the view reads the config pause too; set checks the host (I5)
        p.add_argument("--config-dir", required=True, type=Path)
        if name == "set":
            p.add_argument("--for", dest="for_", type=duration, default=None)
    pk = sub.add_parser("pkg-hold", help="hold one package on one tree (decision 0081)")
    pksub = pk.add_subparsers(dest="action", required=True, parser_class=parser_class)
    for name in ("list", "set", "release"):
        p = pksub.add_parser(name)
        common(p)
        p.add_argument("--config-dir", required=True, type=Path)
        p.add_argument("--host", type=host_id, default=None)
        p.add_argument("--tree", type=one_line, default=None)
        p.add_argument("--package", type=one_line, default=None)
        if name == "set":
            p.add_argument("--for", dest="for_", type=pkg_duration, default=None)
    bad = sub.add_parser("bad-release", help="a rolled-back release held everywhere (0082)")
    bsub = bad.add_subparsers(dest="action", required=True, parser_class=parser_class)
    for name in ("list", "release"):
        p = bsub.add_parser(name)
        common(p)
        p.add_argument("--kind", choices=("pip", "npm", "apt"), default=None)
        p.add_argument("--package", type=one_line, default=None)
        p.add_argument("--version", type=one_line, default=None)


def pkg_duration(value: str) -> timedelta:
    if value not in actions.PKG_HOLD_FOR:
        raise argparse.ArgumentTypeError(
            f"--for must be one of {', '.join(actions.PKG_HOLD_FOR)}, got {value!r}"
        )
    return actions.PKG_HOLD_FOR[value]


def _need(a: argparse.Namespace) -> str:
    missing = [f"--{k}" for k in ("by", "reason") if getattr(a, k) is None]
    if a.cmd == "bad-release":
        missing += [f"--{k}" for k in ("kind", "package", "version") if getattr(a, k) is None]
        return f"{a.cmd} {a.action} needs {', '.join(missing)}" if missing else ""
    if a.cmd == "pkg-hold":
        missing += [f"--{k}" for k in ("host", "tree", "package") if getattr(a, k) is None]
        if a.action == "set" and a.for_ is None:
            missing.append("--for")
        return f"{a.cmd} {a.action} needs {', '.join(missing)}" if missing else ""
    if a.cmd == "pause" and a.host is None:
        missing.append("--host")
    if a.cmd == "pause" and a.action == "set" and a.for_ is None:
        missing.append("--for")
    return f"{a.cmd} {a.action} needs {', '.join(missing)}" if missing else ""


_flag_json = actions.flag_json


def _pkg_hold_list(store: Store, now: datetime) -> list[dict]:
    return [
        {
            "host": h.host,
            "tree": h.tree,
            "package": h.package,
            "until": h.until.isoformat(),
            "by": h.by,
            "reason": h.reason,
        }
        for _, h in sorted(ph.open_pkg_holds(store, now).items())
    ]


def _apply(a: argparse.Namespace, store: Store, now: datetime, cfg: Config | None):
    if a.cmd == "kill":
        if a.action == "status":
            return 0, _flag_json(c.kill_switch(store))
        who = actions.Who(a.by, a.reason)
        r = actions.kill(store, a.action, who, None)
        return r.code, r.out
    if a.cmd == "bad-release":  # decision 0082: fleet-wide, no host or tree
        if a.action == "list":
            return 0, actions.bad_release_list(store)
        who = actions.Who(a.by, a.reason)
        r = actions.bad_release_release(store, a.kind, a.package, a.version, who, None)
        return r.code, r.out
    assert cfg is not None
    if a.cmd == "pkg-hold":
        if a.action == "list":
            return 0, _pkg_hold_list(store, now)
        who = actions.Who(a.by, a.reason)
        if a.action == "set":
            r = actions.pkg_hold_set(store, cfg, a.host, a.tree, a.package, a.for_, now, who, None)
        else:
            r = actions.pkg_hold_release(store, cfg, a.host, a.tree, a.package, now, who, None)
        return r.code, r.out
    if (bad := actions.unknown_host(cfg, a.host)) is not None:
        return 2, bad
    if a.action == "list":
        return 0, pause_list(cfg, store, now, a.host)
    who = actions.Who(a.by, a.reason)
    if a.action == "set":
        r = actions.pause_set(store, cfg, a.host, a.for_, now, who, None)
    else:
        r = actions.pause_release(store, cfg, a.host, now, who, None)
        if r.code == 0 and "config_pause_still_holds_until" in r.out:
            sys.stderr.write(
                "autohotfix: released the ledger pause; the config pause still holds\n"
            )
    return r.code, r.out


def run_control(a: argparse.Namespace, now: datetime, check_state) -> int:
    """`check_state` is cli._check_state: the same bootstrapped-DB gate `lane` uses."""
    read_only = a.action in ("status", "list")
    if not read_only and (bad := _need(a)):
        sys.stderr.write(f"autohotfix: {bad} (decision 0011)\n")
        return 2
    if bad := check_state(a.state, getattr(a, "config_dir", None)):
        sys.stderr.write(f"autohotfix: {bad}\n")
        return 2
    try:
        cfg = load_live(a.config_dir)[1] if hasattr(a, "config_dir") else None
        store = Store(a.state)
        try:
            code, out = _apply(a, store, now, cfg)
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
