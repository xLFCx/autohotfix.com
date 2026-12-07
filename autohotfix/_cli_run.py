# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix run --config-dir C --state S (--keys-dir K | --key F) --known-hosts F
[--secrets-dir D] [--progress P]`: one scheduler pass over every approved host or host under watch
(engine/run.py). With `--keys-dir K` each host's key is `K/host-<id>.key`; `--key F` is one
key for every host (decision 0053 r5). D holds the hypervisor secrets (decision 0050);
without it a risky change with a snapshot/backup net is needs_you. P, when given, names the
host and lane the pass is on (decision 0081 r1, the appliance's Activity page).

Stdout carries exactly one JSON object, the run summary {outcome, reason, rows, changes}.
Exit 0 when every row reached a status and no change failed, 1 when a change failed, 2 when
the run or any host, tree or row did not run (decision 0021). Never a traceback.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from autohotfix._cli_args import add_key_args
from autohotfix.config.model import Host
from autohotfix.cve import osv
from autohotfix.engine.run import RunCtx, RunReport, exit_code, run_once
from autohotfix.registry import NPM_FETCH_MAX_BYTES, Fetcher, UrllibFetcher
from autohotfix.target.runner import Runner, SshRunner


def add_run_parser(sub, parser_class) -> None:
    help_ = "one guarded scheduler pass over every approved or watched host"
    p = sub.add_parser("run", help=help_)
    add_run_args(p)
    p.add_argument(
        "--progress",
        type=Path,
        default=None,
        help="write the host and lane being worked on here; removed at the end (decision 0081)",
    )


def add_run_args(p) -> None:
    """The flags `run` and `reboot` (`_cli_reboot`) share."""
    p.add_argument("--config-dir", required=True, type=Path)
    p.add_argument("--state", required=True, type=Path)
    add_key_args(p)  # --key | --keys-dir (decision 0053 r5)
    p.add_argument("--known-hosts", required=True, type=Path)
    p.add_argument(
        "--secrets-dir",
        type=Path,
        default=None,
        help="hypervisor secret files (decision 0050); needed for safety nets",
    )


def _make_runner(host: Host, key: Path, known_hosts: Path) -> Runner:
    return SshRunner(host, key, known_hosts)


def _make_fetchers() -> dict[str, Fetcher]:
    # npm packuments are large: the lane's own cap, or they read as LookupFailed
    return {"pip": UrllibFetcher(), "npm": UrllibFetcher(max_bytes=NPM_FETCH_MAX_BYTES)}


def _now() -> datetime:
    return datetime.now(UTC)


def _ctx(a: argparse.Namespace) -> RunCtx:
    return RunCtx(
        config_dir=a.config_dir,
        state=a.state,
        keys_dir=a.keys_dir,
        key=a.key,
        known_hosts=a.known_hosts,
        make_runner=_make_runner,
        fetchers=_make_fetchers(),
        osv_fetcher=UrllibFetcher(max_bytes=osv.MAX_BYTES),
        now=_now,
        sleep=time.sleep,
        clock=time.monotonic,
        secrets_dir=a.secrets_dir,
        progress=getattr(a, "progress", None),
    )


def run_cmd(a: argparse.Namespace) -> int:
    try:
        report: RunReport = run_once(_ctx(a))
    except Exception as e:  # noqa: BLE001 - run_once never raises; if it did, say so
        sys.stderr.write(f"autohotfix: run: {type(e).__name__}: {e}\n")
        return 2
    out = {
        "outcome": report.outcome,
        "reason": report.reason,
        "rows": [asdict(r) for r in report.rows],
        "changes": [asdict(c) for c in report.changes],
    }
    code = exit_code(report)
    if report.outcome != "passed":
        sys.stderr.write(f"autohotfix: run {report.outcome}: {report.reason}\n")
    try:
        sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
        sys.stdout.flush()
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"autohotfix: cannot write the result: {type(e).__name__}: {e}\n")
        return code or (1 if report.changes else 2)
    return code
