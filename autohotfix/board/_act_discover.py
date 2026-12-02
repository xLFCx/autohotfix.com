# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/discover` (decision 0076 r2, r6, r7): the CLI's discover, run from /setup.

The app has already checked the Host, the Origin, the session, the serve flags (0076 r1), the
setup lock (taken without blocking: a second setup job never gets here) and the CSRF token.
There is no config-version check: discover precedes import (0076 r2). Here, in this order:

1. Every field is checked with no read at all. A bad one is HTTP 400 that names the field,
   never its value: `cidr` (one textarea, 0-4 non-blank lines, each an IPv4 CIDR the CLI
   accepts, the typed ranges alone at most `cidr.LIMIT` addresses), `own` (absent or `yes`),
   at least one of the two, then `by` and `reason`.
2. The writable state check, the store, then `discover.run.run_scan` with the CLI's own
   factories (looked up on `_cli_discover` at call time, so one monkeypatch fakes both paths)
   and one `keep_going()`: the shutdown stop event and the 600 s deadline (0076 r6).
3. One `board_discover` ledger row (by, reason, via, outcome, counts; no CIDR, no address,
   0076 r5), one address-free one-shot message and one count-only log line (0076 r7).

`run_scan` writes the `discover_run` row itself on every path, also when it re-raises an
unexpected error: this module never writes a second one.
"""

from __future__ import annotations

import importlib
import re
import sys
from datetime import datetime

from autohotfix import actions
from autohotfix.board import _act, _redact, html
from autohotfix.board._import_body import ImportForm
from autohotfix.board._reasons import _state_reason
from autohotfix.board.app import BOARD_BUSY_TIMEOUT, _live_or_none, _redirect, _Resp
from autohotfix.discover import cidr as _cidr
from autohotfix.discover import run as _run
from autohotfix.state.check import check_state

MAX_CIDRS = 4  # lines in the cidr textarea (0076 r2)
DEADLINE_S = 600  # the board's 10-minute bound (0076 r6)
BACK = "/setup"
OK = "discover: {n} addresses scanned, {k} with SSH; see the Discover table"
SKIPPED = "; {s} key scans skipped; scan again"
DID_NOT_RUN = "discover did not run: {why}"
TOO_LARGE = "cidr: more than {limit} addresses"
# Any IPv4 address or CIDR in a did_not_run reason (0076 r7, controller ruling 4): the
# redactor knows the configured addresses, not the ranges typed in this request.
_IPV4 = re.compile(r"(?<![0-9A-Za-z_.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![0-9A-Za-z_])")
_ADDRESS = "<address>"


class _Bad(Exception):
    """A malformed request: HTTP 400 naming the field (a fixed text, never a value)."""


def _check_fields(form: ImportForm) -> tuple[list[str], bool, str, str]:
    """(typed CIDRs, own, by, reason); _Bad on the first bad field. Reads nothing."""
    f = form.fields
    raw = f.get("cidr", [])
    if len(raw) > 1:
        raise _Bad("cidr")
    typed = [line.strip() for line in (raw[0].splitlines() if raw else [])]
    typed = [c for c in typed if c]
    if len(typed) > MAX_CIDRS:
        raise _Bad("cidr")
    for c in typed:
        try:
            _cidr._network(c)
        except ValueError:
            raise _Bad("cidr") from None
    own = f.get("own", [])
    if own not in ([], ["yes"]):
        raise _Bad("own")
    if not typed and not own:
        raise _Bad("cidr")
    try:
        _cidr.plan(typed, [])  # the typed ranges alone, before any probe (as the CLI plans)
    except _cidr.ScanTooLarge:
        raise _Bad(TOO_LARGE.format(limit=_cidr.LIMIT)) from None
    by, reason = (v[0].strip() if len(v := f.get(k, [])) == 1 else None for k in ("by", "reason"))
    if (bad := actions.check_who(by, reason)) is not None:
        raise _Bad(bad)
    return typed, own == ["yes"], by, reason  # type: ignore[return-value]


def _masked(text: str) -> str:
    return _IPV4.sub(_ADDRESS, text)


def _scan(ctx, store, typed: list[str], own: bool, t0: float) -> tuple[str, dict, str]:
    """(outcome, run_scan's context, the did_not_run reason). The factories are the CLI's,
    looked up at call time; an unexpected error is reported by its type name only."""
    cli = importlib.import_module("autohotfix._cli_discover")

    def keep_going() -> bool:
        return not ctx.import_stop.is_set() and ctx.monotonic() - t0 < DEADLINE_S

    try:
        try:
            lr = cli._make_localrunner()
        except Exception as e:  # recorded as run_scan (and the CLI) would, then re-raised
            _run.record_failure(store, _run.new_ctx(typed), e)
            raise
        code, rctx, _ = _run.run_scan(store, typed, own, lr, cli._connect, keep_going)
    except Exception as e:  # noqa: BLE001 - run_scan wrote its row; the type only (0068 r7)
        return "did_not_run", {}, type(e).__name__
    if code == 0:
        return "ok", rctx, ""
    return "did_not_run", rctx, str(rctx.get("reason", ""))


def _run_it(ctx, typed: list[str], own: bool, by: str, reason: str, t0: float) -> str:
    if bad := check_state(ctx.state, ctx.config_dir, busy_timeout=BOARD_BUSY_TIMEOUT):
        _log("did_not_run", None, None)
        return DID_NOT_RUN.format(why=_state_reason(bad))
    try:
        store = ctx.open_store(ctx.state)
    except Exception as e:  # noqa: BLE001
        _log("did_not_run", None, None)
        return DID_NOT_RUN.format(why=_act._why(e))
    tail = ""
    try:
        outcome, rctx, why = _scan(ctx, store, typed, own, t0)
        n, k, s = rctx.get("addresses"), rctx.get("ssh_hosts"), rctx.get("skipped", 0)
        if outcome == "ok":
            msg = OK.format(n=n, k=k) + (SKIPPED.format(s=s) if s else "")
        else:
            msg = DID_NOT_RUN.format(why=_masked(why))
        row = {"by": by, "reason": reason, "via": "board", "outcome": outcome,
               "addresses": n, "ssh_hosts": k, "skipped": s}  # fmt: skip
        try:
            store.ledger_append("board_discover", None, row)
        except Exception as e:  # noqa: BLE001 - the scan's own rows stand
            tail = f" (the board_discover row was not written: {_act._why(e)})"
        _log(outcome, n, k)
    finally:
        if not _act._closed(store):
            tail += _act._UNCLEAN
    return msg + tail


def _log(outcome: str, n, k) -> None:
    sys.stderr.write(f"board: discover {outcome} {_num(n)} addresses {_num(k)} ssh\n")


def _num(v) -> str:
    return "-" if v is None else str(v)


def handle(ctx, session, form: ImportForm, now: datetime) -> _Resp:
    """One `POST /act/discover` after the app's Origin, session, lock and CSRF checks."""
    t0 = ctx.monotonic()
    try:
        typed, own, by, reason = _check_fields(form)
    except _Bad as e:
        sys.stderr.write("board: discover bad request\n")
        body = f"<p>bad request: {html.esc(e.args[0])}</p>"
        return _Resp(400, html.page("Bad request", body, session.csrf))
    msg = _run_it(ctx, typed, own, by, reason, t0)
    return _say(ctx, session, msg)


def _redactor(ctx) -> _redact.Redactors:
    """`build` with the config and the open proposals when a config version exists, else the
    directories alone (as `_act.handle` does); any failure reading them: the directories."""
    try:
        cfg = _live_or_none(ctx.config_dir)
        if cfg is None:
            return _redact.paths_only(ctx)
        store = ctx.open_store(ctx.state)
        try:
            props = store.open_proposals()
        finally:
            store.close()
        return _redact.build(cfg, ctx, props)
    except Exception:  # noqa: BLE001 - the message holds no address already
        return _redact.paths_only(ctx)


def _say(ctx, session, msg: str) -> _Resp:
    ctx.sessions.touch(session.token)  # the scan may have taken minutes (0076 r6)
    ctx.sessions.say(session.token, _redactor(ctx).free(_masked(msg)))  # free text (0068 r7)
    return _redirect(BACK)
