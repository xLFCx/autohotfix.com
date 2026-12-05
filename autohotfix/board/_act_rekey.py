# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/rekey` (launch review B3, decision 0073 as amended 2026-12-05): re-import ONE
already-configured host, replacing its own `autohotfix-<id>` authorized_keys line with the same
key and the appliance's current address (`importer.rekey`).

The app has already checked the Host, the Origin, the session, the setup lock (shared with the
import, taken without blocking), the body (the import's reader: `password` and `key` stay in
bytearrays) and the CSRF token. Here, in this order:

1. Every field with no read at all: `host` (an import id), `confirm` must be `yes` (the explicit
   confirmation step: the form says which line is replaced), at most one `fp` (a fingerprint,
   used only when no host key is pinned for the address), exactly one credential, who and why.
   A bad one is HTTP 400 naming the field, never its value.
2. The live config (the host must be in it: else 400) and the writable state check.
3. `importer.rekey` with the configured `ssh_user`, the person's credential (a pasted key goes
   through `_login_key.written`), by/reason/via. It ledgers `host_rekeyed` or
   `host_rekey_failed` itself.

Every outcome but 400 is a 303 to /setup with one message (redacted like every board message,
0068 r7) and one log line naming the outcome only (0073 r13).
"""

from __future__ import annotations

import contextlib
import re
import sys
from datetime import datetime

from autohotfix import actions
from autohotfix.board import _act, _act_import, _login_key, html
from autohotfix.board._import_body import ImportForm
from autohotfix.board._reasons import _state_reason
from autohotfix.board.app import BOARD_BUSY_TIMEOUT, _live_or_none, _Resp
from autohotfix.importer import ImportRefused, LoginKey, Password, rekey
from autohotfix.importer.keys import IMPORT_ID_RE
from autohotfix.state.check import check_state

_FP_RE = re.compile(r"\ASHA256:[A-Za-z0-9+/]{43}\Z")
CONFIRM = (
    "I confirm: put the same key, for the appliance's current address, in this host's "
    "authorized_keys in place of its own autohotfix line (or as a new line when it has none)"
)


class _Bad(Exception):
    """A malformed request: HTTP 400 naming the field (a fixed name, never a value)."""


def _fields(form: ImportForm) -> tuple[str, str | None, str, str]:
    f = form.fields
    host = _act_import._one(f, "host") if len(f.get("host", [])) == 1 else None
    if host is None or not IMPORT_ID_RE.fullmatch(host):
        raise _Bad("host")
    if f.get("confirm") != ["yes"]:
        raise _Bad("confirm")
    fp = f.get("fp", [])
    if len(fp) > 1 or (fp and fp[0] and not _FP_RE.fullmatch(fp[0])):
        raise _Bad("fp")
    if _act_import._given(form.password) == _act_import._filled(form.key):
        raise _Bad("credential")
    by, reason = (v[0].strip() if len(v := f.get(k, [])) == 1 else None for k in ("by", "reason"))
    if (bad := actions.check_who(by, reason)) is not None:
        raise _Bad(bad)
    return host, (fp[0] or None) if fp else None, by, reason  # type: ignore[return-value]


def _message(host: str, r: rekey.Rekeyed) -> str:
    if r.installed:
        return (f"re-key {host}: installed its line (it had none) for the appliance's current "
                "address and pinned the confirmed host key")  # fmt: skip
    if not r.changed:
        return f"re-key {host}: already allows the appliance's current address; nothing changed"
    msg = f"re-key {host}: done; its line now allows the appliance's current address"
    return msg + (f"; {r.note}" if r.note else "")


def _attempt(ctx, store, form: ImportForm, host, fp, extra) -> tuple[str, str]:
    """(outcome, message) of one re-key; never raises."""
    imp = ctx.importer
    try:
        lr = ctx.make_localrunner()

        def go(cred) -> tuple[str, str]:
            r = rekey.rekey(lr, store, host, cred, fp, imp.keys_dir, imp.known_hosts,
                            ctx.make_session, extra)  # fmt: skip
            return ("done" if r.changed else "unchanged"), _message(host.id, r)

        if _act_import._given(form.password):
            return go(Password(form.password))  # wiped by the router
        with contextlib.ExitStack() as keyfile:
            path = keyfile.enter_context(_login_key.written(form.key, lr))
            return go(LoginKey(path))
    except ImportRefused as r:
        word = "failed" if r.after_write else "did_not_run" if r.did_not_run else "refused"
        return word, f"re-key {host.id}: {word.replace('_', ' ')} at {r.step}: {r.why}"
    except Exception as e:  # noqa: BLE001 - the type only; a write may have happened
        return "cannot tell", f"re-key {host.id}: cannot tell: {_act._why(e)}"


def _run(ctx, form: ImportForm, host, fp, by, reason) -> tuple[str, str]:
    try:
        store = ctx.open_store(ctx.state)
    except Exception as e:  # noqa: BLE001
        return "cannot tell", f"re-key {host.id}: cannot tell: {_act._why(e)}"
    extra = {"by": by, "reason": reason, "via": "board"}
    try:
        outcome, msg = _attempt(ctx, store, form, host, fp, extra)
    finally:
        clean = _act._closed(store)
    return outcome, msg + ("" if clean else _act._UNCLEAN)


def handle(ctx, session, form: ImportForm, now: datetime) -> _Resp:
    """One `POST /act/rekey` after the app's Origin, session, lock and CSRF checks."""
    try:
        hid, fp, by, reason = _fields(form)
        try:
            cfg = _live_or_none(ctx.config_dir)
        except Exception as e:  # noqa: BLE001 - value-free reason only (0068 r7)
            return _say(ctx, session, f"re-key: cannot tell: {_act._why(e)}", "cannot tell")
        if cfg is None:
            return _say(ctx, session, "re-key: not set up yet: import a host first", "refused")
        host = next((h for h in cfg.hosts if h.id == hid), None)
        if host is None:
            raise _Bad("host")
    except _Bad as e:
        _log("bad request")
        body = f"<p>bad request: {html.esc(e.args[0])}</p>"
        return _Resp(400, html.page("Bad request", body, session.csrf))
    if bad := check_state(ctx.state, ctx.config_dir, busy_timeout=BOARD_BUSY_TIMEOUT):
        return _say(ctx, session, f"re-key: cannot tell: {_state_reason(bad)}", "cannot tell")
    outcome, msg = _run(ctx, form, host, fp, by, reason)
    return _say(ctx, session, msg, outcome, cfg)


def _say(ctx, session, msg: str, outcome: str, cfg=None) -> _Resp:
    from autohotfix.board import _redact
    from autohotfix.board.app import _redirect

    ctx.sessions.touch(session.token)  # the login may have taken a while (0073 r7)
    redact = _redact.build(cfg, ctx) if cfg is not None else _redact.paths_only(ctx)
    ctx.sessions.say(session.token, redact.free(msg))  # free text (0068 r7)
    _log(outcome)
    return _redirect(_act_import.BACK)


def _log(outcome: str) -> None:
    sys.stderr.write(f"board: rekey {outcome}\n")
