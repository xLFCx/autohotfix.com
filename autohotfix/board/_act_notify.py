# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/notify_set` (launch review B8; decisions 0062 r5 and 0069 as amended 2026-12-05):
add an alert channel to `global.notify`, or replace the one with that name, and store its secret.

The app has already checked the Host, the Origin, the session, the serve flags (the secret is
entered only where the credential forms are offered, as `hv_add`, 0077 r5), the setup lock
(taken without blocking), the body (`secret` is decoded into a bytearray and never becomes
``str``) and the CSRF token. Here, in this order:

1. Every field with no read: `name`, `kind` and the kind's own fields (a field the kind does not
   use must be empty), built into the channel and checked by the config's own channel builder
   (`config.notify`); who and why; the secret (surrounding whitespace stripped in place, then
   1 to 512 bytes, each 0x20-0x7E, so the file passes the secret-file rules) and the secrets dir
   (`_hv_secret.check_secrets_dir`). A secret for a channel that uses none is refused. A bad
   field is HTTP 400 naming it, never its value.
2. The writable state check and the store, then under the board's writer lock: the live
   config's channel list with this channel added (or the one of the same name, ignoring case,
   replaced). Refused, nothing written (fix round 1, ruling P27-3):
   - a secret together with a change of a LIVE channel: the file is read at send time, so the
     new secret would reach the configured (old) receiver until approval, and a rejection would
     leave it there. A secret is accepted only for a name that is not live, or alone for an
     unchanged live channel (a rotation: no proposal);
   - a name that is not live and needs a secret, with none given: a file already stored under
     that name (a rejected or removed channel's leftover) is never reused for a new receiver;
   - an open `global.notify` proposal, or a list that does not change with no secret given.
   A changed live channel that needs a secret none is stored for is proposed, with a note to
   enter it after approval; one that keeps a stored secret is proposed with a note that the
   secret stays in use for the new settings (enter the new receiver's after approval, or use a
   new name). A name that differs from a live one only in case is refused (its secret file is
   another one: p27 G5, G4 N1).
3. A changed list is ONE `person` proposal `global.notify` through `actions.person_propose`
   (`_act_onboard.propose`, the `proposals add` path, 0060): the channel goes live when the
   person approves it on Proposals. The proposal never holds the secret (0060 r3).
4. Then the secret, when given: `notify-<name>.secret`, 0600, atomic (`_hv_secret`), the file
   the notify transports read at send time, as the CLI user writes it by hand. A rotated secret
   of an unchanged live channel is live at once (the file is not config). Leftover: a removed
   or rejected channel's file stays in the secrets dir (approval is the generic proposal
   machinery, with no per-path hook to delete it; deleting it at the remove submit would break
   the live channel before approval). It is never reused: a new channel of that name must be
   given its own secret, which replaces the file.
5. One `notify_channel_set` ledger row {channel, kind, proposal, secret: "written" |
   "unchanged" | "not written", by, reason, via}: never the secret or the channel's address.

Every outcome but 400 is a 303 to /setup with one message through the redactor (0068 r7) and
one log line naming the outcome only.
"""

from __future__ import annotations

import re
import sys
from datetime import datetime

from autohotfix import actions
from autohotfix._actions_proposals import _current
from autohotfix._ids import HOST_ID_RE
from autohotfix.board import _act, _act_onboard, _redact, html
from autohotfix.board._hv_secret import (
    SecretsDirProblem,
    check_secrets_dir,
    notify_secret_file,
    write_notify_secret,
)
from autohotfix.board._import_body import ImportForm
from autohotfix.board._reasons import _state_reason
from autohotfix.board.app import BOARD_BUSY_TIMEOUT, _redirect, _Resp
from autohotfix.config import _validate
from autohotfix.config import notify as _notify
from autohotfix.state.check import check_state

BACK = "/setup"
MAX_BODY = 8192
SECRET_MAX = 512
KIND = "notify_channel_set"
_BLANK = b" \t\r\n\x0b\x0c"
# The form's fields per kind (the config's own, `config.notify._FIELDS`); `auth` is yes/no,
# `to` is comma- or space-separated.
_USES = {
    "ntfy": ("url", "topic", "auth", "tls_fingerprint"),
    "webhook": ("url", "auth", "tls_fingerprint"),
    "email": ("smtp_host", "port", "tls", "user", "from", "to"),
}
ALL_FIELDS = tuple(sorted({f for fs in _USES.values() for f in fs}))
# The form's selects and their choices, first one preselected. A browser always submits a
# select, so a select the kind does not use is ignored when it holds one of these choices.
SELECTS = {"auth": ("no", "yes"), "tls": ("starttls", "tls", "none")}
NEEDS_SECRET = "channel {} needs a secret: enter it"
LIVE_CHANGE = (
    "channel {} is live: its secret is not replaced together with a change of its settings (the "
    "new secret would go to the configured receiver before approval). Leave the secret empty, "
    "approve the change first, then enter the new secret; or use a new name"
)
CASE_ONLY = (
    "channel {} differs from the configured {} only in case: use the configured name, or a new "
    "name (its secret file would be another one)"
)
KEPT_SECRET = (
    "; its stored secret stays in use for the new settings once approved: if the receiver "
    "changes, enter the secret of the new receiver right after approval, or use a new name instead"
)
NO_SECRET_USE = "secret"  # the 400 field: this channel uses no secret


class _Bad(Exception):
    """A malformed request: HTTP 400 naming the field (a fixed text, never a value)."""


def _one(fields: dict[str, list[str]], name: str, required: bool = True) -> str:
    v = fields.get(name, [])
    if len(v) > 1 or (required and len(v) != 1):
        raise _Bad(name)
    return v[0].strip() if v else ""


def _channel(fields: dict[str, list[str]]) -> dict:
    """The channel document from the form; _Bad naming the first bad field."""
    name, kind = _one(fields, "name"), _one(fields, "kind")
    if not HOST_ID_RE.fullmatch(name):
        raise _Bad("name")
    if kind not in _USES:
        raise _Bad("kind")
    doc: dict = {"name": name, "kind": kind}
    for f in ALL_FIELDS:
        v = _one(fields, f, required=False)
        if f not in _USES[kind]:
            if v and v not in SELECTS.get(f, ()):
                raise _Bad(f)
            continue
        if not v:
            continue
        if f == "auth":
            if v not in ("yes", "no"):
                raise _Bad(f)
            doc[f] = v == "yes"
        elif f == "port":
            if not re.fullmatch(r"[1-9][0-9]{0,4}", v):
                raise _Bad(f)
            doc[f] = int(v)
        elif f == "to":
            doc[f] = [a for a in re.split(r"[,\s]+", v) if a]
        else:
            doc[f] = v
    try:
        _notify._channel(doc, "$")
    except _validate.Failure as e:  # the field only: the problem text may echo the value
        raise _Bad(e.json_path.removeprefix("$.").split("[")[0] or "kind") from None
    return doc


def _secret(form: ImportForm) -> bytearray | None:
    """The secret stripped IN PLACE (`_act_hv._strip_secret`), or None when blank."""
    from autohotfix.board._act_hv import _strip_secret

    if form.secrets.get("secret") is None:
        return None
    s = _strip_secret(form)
    if not s:
        return None
    if len(s) > SECRET_MAX or any(not 0x20 <= c <= 0x7E for c in s):
        raise _Bad("secret")
    return s


def _check(ctx, form: ImportForm) -> tuple[dict, bytearray | None, str, str]:
    chan = _channel(form.fields)
    secret = _secret(form)
    if secret is not None and not _notify.secret_needed(_notify._channel(chan, "$")):
        raise _Bad(NO_SECRET_USE)
    f = form.fields
    by, reason = (v[0].strip() if len(v := f.get(k, [])) == 1 else None for k in ("by", "reason"))
    if (bad := actions.check_who(by, reason)) is not None:
        raise _Bad(bad)
    if secret is not None:
        try:
            check_secrets_dir(ctx.secrets_dir)
        except SecretsDirProblem as e:
            raise _Bad(f"secrets_dir: {e}") from None
    return chan, secret, by, reason  # type: ignore[return-value]


def _stored(ctx, name: str) -> bool:
    try:
        return notify_secret_file(ctx.secrets_dir, name).is_file()
    except Exception:  # noqa: BLE001 - cannot tell: ask for it
        return False


def _run(ctx, store, chan: dict, secret, who) -> tuple[str, str]:
    """(outcome, message), under the board's writer lock."""
    name = chan["name"]
    _, doc = _current(ctx.config_dir)
    g = doc.get("global") if isinstance(doc.get("global"), dict) else {}
    old = list(g.get("notify") or [])
    new, put, live_name = [], False, None
    for c in old:
        if isinstance(c, dict) and str(c.get("name")).lower() == name.lower():
            new.append(chan)
            put, live_name = True, str(c.get("name"))
        else:
            new.append(c)
    if put and live_name != name:  # G4 N1: the secret file is per exact name
        return "refused", "refused: " + CASE_ONLY.format(name, live_name)
    if not put:
        new.append(chan)
    model = _notify._channel(chan, "$")
    needed = _notify.secret_needed(model)
    later = ""
    if new != old and put and secret is not None:  # fix round 1 I1
        return "refused", "refused: " + LIVE_CHANGE.format(name)
    if secret is None and needed and not put:  # fix round 1 M1: never a leftover file
        return "refused", "refused: " + NEEDS_SECRET.format(name)
    if secret is None and needed and new != old:  # a live channel, changed (exact name)
        if not _stored(ctx, name):
            later = "; enter its secret once the proposal is approved (sends fail until then)"
        else:  # G4 N2: the stored secret goes to the new settings
            later = KEPT_SECRET
    pid = None
    if new != old:
        r = _act_onboard.propose(store, ctx, who, [(_act_onboard.NOTIFY, new)], doc)
        if r.code != 0:
            return "refused", f"refused: {r.out}"
        pid = r.out[0]
    elif secret is None:
        return "refused", "refused: " + _act_onboard.NOTHING
    state, note = "unchanged", ""
    if secret is not None:
        try:
            write_notify_secret(ctx.secrets_dir, name, secret)
            state = "written"
        except (SecretsDirProblem, OSError) as e:
            state = "not written"
            note = f"; the secret was NOT stored ({type(e).__name__}): enter it again"
    row = {"channel": name, "kind": chan["kind"], "proposal": pid, "secret": state,
           "by": who.by, "reason": who.reason, "via": "board"}  # fmt: skip
    try:
        store.ledger_append(KIND, None, row)
    except Exception as e:  # noqa: BLE001 - what was written stands (0021)
        note += f" (the {KIND} row was not written: {_act._why(e)})"
    parts = []
    if pid is not None:
        parts.append(f"proposal #{pid} added: approve it on Proposals")
    if state == "written":
        parts.append("its secret is stored")
    word = "done" if state != "not written" else "failed"
    return word, f"{word}: alert channel {name}: " + "; ".join(parts) + later + note


def handle(ctx, session, form: ImportForm, now: datetime) -> _Resp:
    """One `POST /act/notify_set` after the app's gates, the setup lock and the CSRF check."""
    try:
        chan, secret, by, reason = _check(ctx, form)
    except _Bad as e:
        _log("bad request")
        body = f"<p>bad request: {html.esc(e.args[0])}</p>"
        return _Resp(400, html.page("Bad request", body, session.csrf))
    who = actions.Who(by, reason)
    try:
        bad = check_state(ctx.state, ctx.config_dir, busy_timeout=BOARD_BUSY_TIMEOUT)
    except Exception as e:  # noqa: BLE001 - the type only
        bad = _act._why(e)
    if bad:
        return _say(ctx, session, "cannot tell", f"cannot tell: {_state_reason(bad)}")
    try:
        store = ctx.open_store(ctx.state)
    except Exception as e:  # noqa: BLE001
        return _say(ctx, session, "cannot tell", f"cannot tell: {_act._why(e)}")
    try:
        with _act._LOCK:
            outcome, msg = _run(ctx, store, chan, secret, who)
    except Exception as e:  # noqa: BLE001 - the type only; a write may have happened
        outcome = "cannot tell"
        msg = f"cannot tell: {_act._why(e)}; see Setup and Proposals for what was written"
    finally:
        clean = _act._closed(store)
    return _say(ctx, session, outcome, msg + ("" if clean else _act._UNCLEAN))


def _say(ctx, session, outcome: str, msg: str) -> _Resp:
    ctx.sessions.say(session.token, _redact.paths_only(ctx).free(msg))
    _log(outcome)
    return _redirect(BACK)


def _log(outcome: str) -> None:
    sys.stderr.write(f"board: notify_set {outcome}\n")
