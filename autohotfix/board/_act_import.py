# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/import` (decision 0073 r4-r7, r12, r13): the CLI's import, run from /setup.

The app has already checked the Host, the Origin, the session, the import lock (taken without
blocking: a second submit never gets here) and the CSRF token. Here, in this order:

1. Every field is checked with no read at all (0073 r4). A bad one is HTTP 400 that names the
   field, never its value (an `fp-<addr>` field is named "fp": its name holds an address).
2. The state DB (read-only probe), the live config and the `discovered` rows are read: each
   host must be discovered and not in the config, and `approve_v1` must be `yes` when no
   config version exists. Still 400, still before any writable open or runner call.
3. The writable state check, the store, the keys dir (0700), the credential, then
   `importer.batch.run_batch` with by/reason/via, the shutdown `stop` event and the 10-minute
   deadline (checked before each host).

The password is the form's own bytearray inside `importer.Password` (the router wipes it when
this returns). A pasted key goes through `_login_key.written`, whose dir is gone before this
returns. Every outcome but 400 is a 303 to /setup with one address-free message (0073 r12),
set after `Sessions.touch` (r7), and one log line of counts (r13).
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
import sys
from datetime import datetime

from autohotfix import actions
from autohotfix.board import _act, _login_key, _redact, html
from autohotfix.board._import_body import ImportForm
from autohotfix.board._reasons import _state_reason
from autohotfix.board.app import BOARD_BUSY_TIMEOUT, _live_or_none, _redirect, _Resp
from autohotfix.board.page_setup_import import zones
from autohotfix.config.addr import canonical
from autohotfix.importer import ImportRefused, LoginKey, Password
from autohotfix.importer.batch import BatchArgs, HostOutcome, run_batch
from autohotfix.state import discovered
from autohotfix.state.check import check_state
from autohotfix.state.readonly import open_read_only
from autohotfix.target._ssh_common import _USER_RE

MAX_HOSTS = 4  # per submit (0073 r7)
DEADLINE_S = 600  # the board's 10-minute bound, checked before each host (0073 r7)
BUSY = (  # the shared setup lock (0073 r6, 0074 r8, 0076 r6)
    "another setup job is already running (import, connection check, discover or inventory)"
)
BACK = "/setup"
DETAILS = "details in the Import table on Setup"
DEADLINE_HIT = "not started: the 10-minute limit was reached; submit them again"  # 0073 r7
_FP_RE = re.compile(r"\ASHA256:[A-Za-z0-9+/]{43}\Z")
_BLANK = b" \t\r\n"
_KINDS = ("imported", "refused", "did_not_run", "failed", "not_started")


class _Bad(Exception):
    """A malformed request: HTTP 400 naming the field (a fixed name, never a value)."""


class _CannotTell(Exception):
    """A source the import needs cannot be read: 303 with "cannot tell", nothing run."""


class _CollectSink:
    """The batch's lines are not printed (they hold addresses): only where each host went."""

    def __init__(self) -> None:
        self.wheres: list[str] = []

    def refused(self, addr, r) -> None:
        pass

    def imported(self, doc, where) -> None:
        self.wheres.append(where)

    def note(self, line) -> None:
        pass


def _one(fields: dict[str, list[str]], name: str) -> str:
    v = fields.get(name, [])
    if len(v) != 1:
        raise _Bad(name)
    return v[0]


def _filled(b: bytearray | None) -> bool:
    """A key with something in it besides blank space (a textarea always posts the field)."""
    return b is not None and any(c not in _BLANK for c in b)


def _given(b: bytearray | None) -> bool:
    """A password of any length: blank space is a valid password, sent as typed."""
    return b is not None and len(b) > 0


def _check_fields(form: ImportForm) -> tuple[list[tuple[str, str]], str, str, str, str]:
    """(pairs, user, tz, by, reason); _Bad on the first bad field. Reads nothing."""
    f = form.fields
    hosts = f.get("host", [])
    if not 1 <= len(hosts) <= MAX_HOSTS or len(set(hosts)) != len(hosts):
        raise _Bad("hosts")
    pairs: list[tuple[str, str]] = []
    for raw in hosts:
        try:
            ipaddress.IPv4Address(raw)
        except ValueError:
            raise _Bad("host") from None
        fp = f.get(f"fp-{raw}", [])
        if len(fp) != 1 or not _FP_RE.fullmatch(fp[0]):
            raise _Bad("fp")
        pairs.append((canonical(raw), fp[0]))
    if len({a for a, _ in pairs}) != len(pairs):
        raise _Bad("hosts")
    user = _one(f, "user")
    if not _USER_RE.fullmatch(user):
        raise _Bad("user")
    if _given(form.password) == _filled(form.key):
        raise _Bad("credential")
    tz = _one(f, "tz")
    if tz not in zones():  # the cached list: no zone file is opened for a posted name
        raise _Bad("tz")
    by, reason = (v[0].strip() if len(v := f.get(k, [])) == 1 else None for k in ("by", "reason"))
    if (bad := actions.check_who(by, reason)) is not None:
        raise _Bad(bad)
    return pairs, user, tz, by, reason  # type: ignore[return-value]


def _check_targets(ctx, form: ImportForm, pairs: list[tuple[str, str]]) -> bool:
    """Whether a config version exists. _Bad for an undiscovered or configured host or a
    missing v1 approval; _CannotTell when the state or config cannot be read."""
    if bad := check_state(ctx.state, ctx.config_dir, read_only=True):
        raise _CannotTell(_state_reason(bad))
    try:
        cfg = _live_or_none(ctx.config_dir)
    except Exception as e:  # noqa: BLE001 - the type only (0068 r7)
        raise _CannotTell(_act._why(e)) from None
    if cfg is None and form.fields.get("approve_v1") != ["yes"]:
        raise _Bad("approve_v1")
    mine = {canonical(h.addr) for h in cfg.hosts} if cfg is not None else set()
    try:
        store = open_read_only(ctx.state)
        try:
            seen = [discovered.get(store, a) for a, _ in pairs]
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001
        raise _CannotTell(_act._why(e)) from None
    for (a, _), row in zip(pairs, seen, strict=True):
        if row is None or a in mine:
            raise _Bad("host")
    return cfg is not None


def _summary(outs: list[HostOutcome]) -> tuple[str, dict[str, int]]:
    n = {k: sum(1 for o in outs if o.kind == k) for k in _KINDS}
    ids = [o.host_id for o in outs if o.kind == "imported" and o.host_id]
    done = f"{n['imported']} imported" + (f" ({', '.join(ids)})" if ids else "")
    text = (
        f"import: {done}, {n['refused']} refused, {n['did_not_run']} did not run, "
        f"{n['failed']} failed, {n['not_started']} not started"
    )
    return text, n


def _run(ctx, form: ImportForm, pairs, user, tz, by, reason, now: datetime) -> str:
    """Run the batch; the message. Raises _CannotTell before anything ran."""
    if bad := check_state(ctx.state, ctx.config_dir, busy_timeout=BOARD_BUSY_TIMEOUT):
        raise _CannotTell(_state_reason(bad))
    imp = ctx.importer
    try:
        store = ctx.open_store(ctx.state)
    except Exception as e:  # noqa: BLE001
        raise _CannotTell(_act._why(e)) from None
    sink, msg = _CollectSink(), ""
    try:
        try:
            imp.keys_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            lr = ctx.make_localrunner()
            a = BatchArgs(
                ctx.config_dir, imp.keys_dir, imp.known_hosts, tz, user, by,
                extra={"by": by, "reason": reason, "via": "board"},
            )  # fmt: skip

            hit: list[bool] = []  # the deadline stopped the batch (not the stop event)

            def expired() -> bool:
                if (ctx.clock() - now).total_seconds() >= DEADLINE_S:
                    hit.append(True)
                    return True
                return False

            def batch(cred) -> list[HostOutcome]:
                return run_batch(
                    a, lr, store, cred, pairs, ctx.make_session, sink,
                    stop=ctx.import_stop, expired=expired,
                )  # fmt: skip

            if _given(form.password):
                outs, tail = batch(Password(form.password)), DETAILS  # wiped by the router
            else:
                with contextlib.ExitStack() as keyfile:
                    try:  # only the key check: a refusal from the batch is not the key's
                        path = keyfile.enter_context(_login_key.written(form.key, lr))
                    except ImportRefused as r:  # the key itself: no host was contacted
                        path, kind = None, "did_not_run" if r.did_not_run else "refused"
                        outs = [HostOutcome(x, kind, step=r.step) for x, _ in pairs]
                        tail = r.why
                    if path is not None:
                        outs, tail = batch(LoginKey(path)), DETAILS
            text, n = _summary(outs)
            msg = f"{text}; {tail}"
            if hit and n["not_started"]:
                msg += f"; {DEADLINE_HIT}"
            if "v1" in sink.wheres:
                msg += f"; configuration v1 approved by {by}"
            _log(_counts(len(pairs), n))
        except Exception as e:  # noqa: BLE001 - the type only; a write may have happened
            msg = f"import: cannot tell: {_act._why(e)}; see the Import table on Setup"
            _log("import cannot tell")
    finally:
        if not _act._closed(store):
            msg += _act._UNCLEAN
    return msg


def _counts(total: int, n: dict[str, int]) -> str:
    return (
        f"import {total} hosts: {n['imported']} imported, {n['refused']} refused, "
        f"{n['did_not_run']} did not run, {n['failed']} failed, {n['not_started']} not started"
    )


def _log(text: str) -> None:
    sys.stderr.write(f"board: {text}\n")


def handle(ctx, session, form: ImportForm, now: datetime) -> _Resp:
    """One `POST /act/import` after the app's Origin, session, lock and CSRF checks."""
    try:
        pairs, user, tz, by, reason = _check_fields(form)
        _check_targets(ctx, form, pairs)
    except _Bad as e:
        _log("import bad request")
        body = f"<p>bad request: {html.esc(e.args[0])}</p>"
        return _Resp(400, html.page("Bad request", body, session.csrf))
    except _CannotTell as e:
        msg = f"import: cannot tell: {e.args[0]}"
        _log("import cannot tell")
        return _say(ctx, session, msg)
    try:
        msg = _run(ctx, form, pairs, user, tz, by, reason, now)
    except _CannotTell as e:
        msg = f"import: cannot tell: {e.args[0]}"
        _log("import cannot tell")
    return _say(ctx, session, msg)


def _say(ctx, session, msg: str) -> _Resp:
    ctx.sessions.touch(session.token)  # the import may have taken minutes (0073 r7)
    ctx.sessions.say(session.token, _redact.paths_only(ctx).free(msg))  # free text (0068 r7)
    return _redirect(BACK)
