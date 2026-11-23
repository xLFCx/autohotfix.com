# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Command line: run ONE lane row for one tree on one host and record it in the ledger.

Exit codes (decision 0021): 0 passed (or a successful --plan-only), 1 failed, 2 did_not_run.
Any problem with arguments, config, host state or an unexpected exception is did_not_run
(2) with the reason on stderr: a traceback exit 1 would read as "failed". An unexpected
exception raised by apply_pip itself (it already contains write-phase errors and reports
those as a failed result) is reported did_not_run.
--plan-only runs preview_pip (preview + registry + decide, never writes): exit 0 when the
preview ran and the verdict is apply/wait/refuse/hold (the verdict is in the JSON), 2 when
the verdict or the preview is did_not_run, 1 when the preview itself changed the target.
Stdout carries exactly one JSON object and nothing else.
After an apply whose outcome is not did_not_run (something may have been written), a failure
to serialise, record in the ledger or print the result exits 1 with the reason on stderr,
never 2 (decisions 0021, 0040). In preview mode such a failure is still 2. The same holds
when building the result fails after apply_pip returned: the ledger row then carries the
lane's `outcome` and a `payload_error`.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from autohotfix.config import ConfigError, load_live
from autohotfix.config.access import is_paused
from autohotfix.config.model import Host
from autohotfix.engine.decide import Row, Waivers
from autohotfix.lanes.pip import apply_pip, preview_pip
from autohotfix.lanes.result import LaneResult
from autohotfix.registry import Fetcher, UrllibFetcher
from autohotfix.state.store import Store
from autohotfix.target.runner import Runner, SshRunner
from autohotfix.versions import InvalidVersion, Version, normalize_name

_EXIT = {"passed": 0, "failed": 1, "did_not_run": 2}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # one line, exit 2 (never a traceback)
        sys.stderr.write(f"autohotfix: {message}\n")
        raise SystemExit(2)


def _make_runner(host: Host, key: Path, known_hosts: Path) -> Runner:
    return SshRunner(host, key, known_hosts)


def _make_fetcher() -> Fetcher:
    return UrllibFetcher()


def _now() -> datetime:
    return datetime.now(UTC)


def _pkg(value: str) -> tuple[str, str]:
    name, sep, ver = value.partition("==")
    if not sep or not name or not ver or "==" in ver:
        raise argparse.ArgumentTypeError(f"--pkg must look like name==version, got {value!r}")
    try:
        norm = normalize_name(name)
        Version.parse(ver)
    except (ValueError, InvalidVersion) as e:
        raise argparse.ArgumentTypeError(f"bad --pkg {value!r}: {e}") from None
    return norm, ver


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog="autohotfix")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_Parser)
    lane = sub.add_parser("lane", help="run one lane row")
    lsub = lane.add_subparsers(dest="lane", required=True, parser_class=_Parser)
    pip = lsub.add_parser("pip", help="one pip row for one tree")
    pip.add_argument("--config-dir", required=True, type=Path)
    pip.add_argument("--state", required=True, type=Path)
    pip.add_argument("--host", required=True)
    pip.add_argument("--tree", required=True)
    pip.add_argument("--pkg", required=True, action="append", type=_pkg)
    pip.add_argument("--key", required=True, type=Path)
    pip.add_argument("--known-hosts", required=True, type=Path)
    pip.add_argument("--plan-only", action="store_true")
    pip.add_argument("--tag", default=None)
    return p


def _payload(res: LaneResult) -> dict:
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
        "before": dict(res.before),
        "after": None if res.after is None else dict(res.after),
        "manifest_restored": res.manifest_restored,
        "artifacts": dict(res.artifacts),
    }


def _refusal(detail: str) -> dict:
    return {
        "outcome": "did_not_run",
        "all_checks_ran": False,
        "decision": None,
        "changes": [],
        "steps": [{"name": "precondition", "ok": False, "detail": detail}],
        "backups": [],
        "root_drift": [],
        "install_sent": False,
        "before": {},
        "after": None,
        "manifest_restored": None,
        "artifacts": {},
    }


def _run_pip(a: argparse.Namespace) -> tuple[int, dict | None, str | None]:
    """Returns (exit, payload, error). payload None = nothing to record (no config)."""
    now = _now()
    try:
        _, cfg = load_live(a.config_dir)
    except ConfigError as e:
        return 2, None, f"config: {e}"
    kind = "lane_pip_plan" if a.plan_only else "lane_pip"
    tag = a.tag or f"cli-{now:%Y%m%d%H%M%S}"
    hosts = [h for h in cfg.hosts if h.id == a.host]
    host = hosts[0] if hosts else None
    tree = next((t for t in host.trees if t.path == a.tree), None) if host else None
    if host is None:
        why = f"unknown host {a.host!r}"
    elif not host.approved:
        why = "host not approved"
    elif is_paused(cfg, host.id, now):
        why = f"host paused until {host.paused_until}"
    elif tree is None:
        why = f"unknown tree {a.tree!r} on host {host.id}"
    elif tree.kind != "pip" or not tree.enabled:
        why = f"tree {tree.path} is not an enabled pip tree"
    else:
        why = ""
    if why:
        return 2, _refusal(why) | {"_kind": kind}, why
    assert host is not None and tree is not None
    row = Row(host.id, tree.path, tuple(a.pkg))
    try:
        runner = _make_runner(host, a.key, a.known_hosts)
        if a.plan_only:
            res = preview_pip(
                runner, tree, row, _make_fetcher(), now, cfg.global_.min_release_age_h, Waivers()
            )
            payload = _payload(res) | {"mode": "preview"}
            d = res.decision
            if d is not None and d.verdict != "did_not_run" and res.outcome != "failed":
                code = 0  # the preview ran; wait/refuse/hold are verdicts, not failures
            else:
                code = _EXIT[res.outcome]
            payload["_kind"] = kind
            return code, payload, None
        else:
            res = apply_pip(
                runner, tree, row, _make_fetcher(), now, cfg.global_.min_release_age_h,
                Waivers(), tag,
            )  # fmt: skip
    except Exception as e:  # noqa: BLE001 - never a traceback exit 1
        msg = f"{type(e).__name__}: {e}"
        return 2, _refusal(msg) | {"_kind": kind}, msg
    try:
        payload = _payload(res) | {"mode": "apply"}
    except Exception as e:  # noqa: BLE001 - apply_pip returned: something may have been written
        return _broken_payload(res, kind, f"{type(e).__name__}: {e}")
    payload["_kind"] = kind
    return _EXIT[payload["outcome"]], payload, None


def _broken_payload(res: LaneResult, kind: str, msg: str) -> tuple[int, dict, str]:
    """0021/0040: the apply ran but its result could not be built. Record the lane's own
    outcome with the error; exit 1 unless the lane said did_not_run (nothing was written)."""
    outcome = getattr(res, "outcome", "failed")
    if outcome not in ("passed", "failed", "did_not_run"):
        outcome = "failed"
    payload = {
        "outcome": outcome,
        "all_checks_ran": getattr(res, "all_checks_ran", False) is True,
        "mode": "apply",
        "payload_error": msg,
        "_kind": kind,
    }
    return (2 if outcome == "did_not_run" else 1), payload, f"cannot build the result: {msg}"


def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    try:
        code, payload, err = _run_pip(a)
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"autohotfix: {type(e).__name__}: {e}\n")
        return 2
    if err:
        sys.stderr.write(f"autohotfix: {err}\n")
    if payload is None:
        return code
    kind = payload.pop("_kind")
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
            store.ledger_append(kind, a.host, payload)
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
