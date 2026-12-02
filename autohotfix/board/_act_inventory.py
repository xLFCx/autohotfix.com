# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/inventory` (decision 0076 r3, r5, r6, r7): the CLI's inventory, run from /setup.

The app has already checked the Host, the Origin, the session, the serve flags (0076 r1), that a
config version exists (before the body was read), the setup lock (taken without blocking) and
the CSRF token. Here, in this order:

1. Every field is checked with no read at all. A bad one is HTTP 400 that names the field,
   never its value: `host` (repeated, at least one, none blank, no duplicate), `by`, `reason`.
2. The writable state check, the store, the live config and the targets (the config's hosts in
   config order, then the hosts only in an open `hosts[<id>]` proposal). A ticked id that is not
   a target is still 400 naming `host`, before any runner or connection is made.
3. `inventory.batch.run_hosts` over the ticked targets in target order (not form order), with
   the CLI's own factories (looked up on `_cli_inventory` at call time, so one monkeypatch fakes
   both paths) and one `keep_going()`: the shutdown stop event and the 600 s deadline (0076 r6).
   A missing key is that host's `_NoKey` (did_not_run), an unreadable secret is a note on each
   host: neither stops the run. The targets not reached are `not_started`, with no ledger row.
4. One `board_inventory` ledger row (by, reason, via, counts, the ids; no address, 0076 r5),
   one count-only log line and one message through the address mask and `redact.free` (0076 r7).
"""

from __future__ import annotations

import importlib
import sys
from datetime import datetime

from autohotfix import actions
from autohotfix.board import _act, _act_setup, html
from autohotfix.board._import_body import ImportForm
from autohotfix.board._reasons import _state_reason
from autohotfix.board.app import BOARD_BUSY_TIMEOUT, _Resp
from autohotfix.config.write import load_live
from autohotfix.inventory import batch
from autohotfix.state.check import check_state
from autohotfix.target.keys import key_for
from autohotfix.target.runner import TargetUnreachable

OK = "inventory: {p} passed, {d} did not run, {n} not started{ids}; approve the proposals on Proposals"
DID_NOT_RUN = "inventory did not run: {why}"


class _Bad(Exception):
    """A malformed request: HTTP 400 naming the field (a fixed text, never a value)."""


def _check_fields(form: ImportForm) -> tuple[list[str], str, str]:
    """(ticked ids, by, reason); _Bad on the first bad field. Reads nothing."""
    f = form.fields
    hosts = f.get("host", [])
    if not hosts or any(not h for h in hosts) or len(set(hosts)) != len(hosts):
        raise _Bad("host")
    by, reason = (v[0].strip() if len(v := f.get(k, [])) == 1 else None for k in ("by", "reason"))
    if (bad := actions.check_who(by, reason)) is not None:
        raise _Bad(bad)
    return hosts, by, reason  # type: ignore[return-value]


def _bad(session, field: str) -> _Resp:
    sys.stderr.write("board: inventory bad request\n")
    body = f"<p>bad request: {html.esc(field)}</p>"
    return _Resp(400, html.page("Bad request", body, session.csrf))


def _runner_for(ctx, cli):
    """The CLI's `_runner` with the board's keys dir and known hosts: a missing key is the
    host's `_NoKey` (did_not_run, nothing sent), as on the CLI."""
    imp = ctx.importer

    def make(host):
        try:
            return cli._make_runner(host, key_for(host, None, imp.keys_dir), imp.known_hosts)
        except TargetUnreachable as e:
            return cli._NoKey(e)

    return make


def _run_it(ctx, session, hosts: list[str], by: str, reason: str, t0: float) -> _Resp | str:
    """The message, or a 400 for a ticked id that is not a target."""
    if bad := check_state(ctx.state, ctx.config_dir, busy_timeout=BOARD_BUSY_TIMEOUT):
        _log_dnr()
        return DID_NOT_RUN.format(why=_state_reason(bad))
    try:
        store = ctx.open_store(ctx.state)
    except Exception as e:  # noqa: BLE001
        _log_dnr()
        return DID_NOT_RUN.format(why=_act._why(e))
    tail = ""
    try:
        try:
            _, cfg = load_live(ctx.config_dir)
            targets = batch.targets(store, cfg)
        except Exception as e:  # noqa: BLE001 - a fixed reason, never a value
            _log_dnr()
            return DID_NOT_RUN.format(why=_act._why(e))
        if set(hosts) - {t[0] for t in targets}:
            return _bad(session, "host")
        ticked = set(hosts)
        targets = [t for t in targets if t[0] in ticked]  # target order, not form order
        cli = importlib.import_module("autohotfix._cli_inventory")
        imp = ctx.importer
        backends, errors = batch.backends(cfg, ctx.secrets_dir, imp.known_hosts, cli._make_backend)
        results, not_started = batch.run_hosts(
            store, cfg, targets, _runner_for(ctx, cli), backends, errors,
            _act_setup.keep_going(ctx, t0),
        )  # fmt: skip
        p = sum(1 for _, r in results if r.outcome == "passed")
        d, n = len(results) - p, len(not_started)
        ids = f" ({', '.join(not_started)})" if n else ""
        msg = OK.format(p=p, d=d, n=n, ids=ids)
        row = {"by": by, "reason": reason, "via": "board", "outcome": "ok", "passed": p,
               "did_not_run": d, "not_started": n, "hosts": [t[0] for t in targets]}  # fmt: skip
        try:
            store.ledger_append("board_inventory", None, row)
        except Exception as e:  # noqa: BLE001 - the hosts' own rows stand
            tail = f" (the board_inventory row was not written: {_act._why(e)})"
        sys.stderr.write(f"board: inventory {p} passed {d} did_not_run {n} not_started\n")
    finally:
        if not _act._closed(store):
            tail += _act._UNCLEAN
    return msg + tail


def _log_dnr() -> None:
    sys.stderr.write("board: inventory did_not_run\n")


def handle(ctx, session, form: ImportForm, now: datetime) -> _Resp:
    """One `POST /act/inventory` after the app's Origin, session, config, lock and CSRF checks."""
    t0 = ctx.monotonic()
    try:
        hosts, by, reason = _check_fields(form)
    except _Bad as e:
        return _bad(session, e.args[0])
    out = _run_it(ctx, session, hosts, by, reason, t0)
    if isinstance(out, _Resp):
        return out
    return _act_setup.say(ctx, session, out)  # masked, then redact.free (0076 r7)
