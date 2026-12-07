# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/<name>`: the control actions with the CLI's own rules (decision 0069), the three
proposal actions of decision 0070 and the `safety_net` pick of decision 0075 r4
(`_act_proposals`), the observe actions of decision 0076 r4 (`_act_observe`),
`forget_host_key` (launch review r6, `_act_hostaccess`) and the onboarding forms of launch
review B8 (`_act_onboard`: unit pickup, reboot policy, the watch toggle, removing and testing an
alert channel), and the package hold set and release of decision 0081 r4 (the package posted as
`name`).

The app has already checked the Host, the Origin, the session and the CSRF token (0067 r5).
Here: the action's fields are checked before any read (a bad one is 400 and names the field,
never its value), then the live config, the writable state check (0059), one store and ONE
`actions.*` call with via="board". Every outcome but 400 is a 303 to the form's `back` page
with a one-shot message, so a reload is a GET and never repeats the write (post, redirect,
get). Anything that cannot be read is "cannot tell" and writes nothing (0021). The log line
names the action and the outcome only: never who, why, host or tag (0044, 0069 r6).

Order (0069 r5): the read-only config load, then the host check (an unknown host is 400 before
any writable open), then the writable state check. Each lock wait of a writable open (the store
takes one per migration) is bounded by BOARD_BUSY_TIMEOUT. A write that happened never reads as
"cannot tell": a failed close after the action returned keeps its outcome and says the database
did not close cleanly. The open proposals are read before the action, so an address that only
a proposal carries is redacted from the message even after the action closed it (0070 r2). When
that read fails a control action still runs (config-only redaction, `_NO_PROPS` suffix); a
proposal action is "cannot tell".
"""

from __future__ import annotations

import re
import sys
import threading
from collections.abc import Callable
from datetime import datetime

from autohotfix import actions
from autohotfix._ids import HOST_ID_RE
from autohotfix.board import _act_hostaccess as _ah
from autohotfix.board import _act_observe as _ao
from autohotfix.board import _act_onboard as _ob
from autohotfix.board import _act_proposals as _ap
from autohotfix.board import _redact, html
from autohotfix.board._reasons import _reason, _state_reason
from autohotfix.board.app import (
    BOARD_BUSY_TIMEOUT,
    NOT_SET_UP_ACTION,
    READ_ERRORS,
    CannotTell,
    _redirect,
    _Resp,
)
from autohotfix.config.write import has_version, load_live
from autohotfix.lanes._common import TAG_RE
from autohotfix.state.bad_releases import LANES, VERSION_RE
from autohotfix.state.check import check_state
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.pkg_holds import APT_TREE, PACKAGE_RE

ACTIONS: dict[str, tuple[str, ...]] = {
    "pause_set": ("host", "for"),
    "pause_release": ("host",),
    "hold_release": ("host",),
    "needs_human_ack": ("host", "tag"),
    "kill_set": (),
    "kill_clear": (),
    "breaker_resume": (),
    "proposals_approve": ("base_version",),  # 0070 r3, with the ids (`_ids`)
    "proposals_reject": (),
    "sign_off": ("host",),
    "safety_net": ("host", "choice", "at"),  # 0075 r4; 0069 as amended 2026-12-01
    "observe_start": ("host", "hours"),  # 0076 r4
    "observe_propose": ("host",),
    "observe_propose_all": (),
    "forget_host_key": ("addr",),  # launch review r6 (0069 as amended 2026-12-05)
    # 0081 r4; the package is posted as `name` (no action field starts with `p`: _ap.ids)
    "pkg_hold_set": ("host", "tree", "name", "hold_for"),
    "pkg_hold_release": ("host", "tree", "name"),
    "bad_release_release": ("kind", "name", "version"),  # decision 0082
    **_ob.FIELDS,  # launch review B8 (0069 as amended 2026-12-05)
}
_FIELD_OK: dict[str, Callable[[str], bool]] = {
    "host": lambda v: HOST_ID_RE.fullmatch(v) is not None,
    "tag": lambda v: TAG_RE.fullmatch(v) is not None,
    "for": lambda v: v in actions.PAUSE_FOR,
    "base_version": lambda v: _ap.BASE_RE.fullmatch(v) is not None,
    "choice": lambda v: v == "none" or _ap.storage_ok(v),
    "at": lambda v: _ap.AT_RE.fullmatch(v) is not None,  # 0075 r4 as amended 2026-12-01
    # 0076 r4: digits only, no sign, space, point, exponent or leading zero; 1-720
    "hours": lambda v: re.fullmatch(r"[1-9][0-9]{0,2}", v) is not None and int(v) <= 720,
    "addr": _ah.addr_ok,  # an IP literal in canonical form
    # 0081 r4: `apt` or an absolute path here; a configured tree of the host once the config
    # is read (`_act`), and again in the action
    "tree": lambda v: v == APT_TREE or _TREE_RE.fullmatch(v) is not None,
    "name": lambda v: PACKAGE_RE.fullmatch(v) is not None,  # no wildcards (0081 r4)
    "hold_for": lambda v: v in actions.PKG_HOLD_FOR,  # at most 30 days
    "kind": lambda v: v in LANES,  # decision 0082: pip, npm or apt
    "version": lambda v: VERSION_RE.fullmatch(v) is not None,
    **_ob.FIELD_OK,
}
_TREE_RE = re.compile(r"\A/[^\x00-\x1f\x7f]{0,4095}\Z")
_BACK = re.compile(r"\A/(?:hosts(?:/(?P<id>[^/]+))?|proposals|setup|observation)?\Z")
_UNEXPECTED = (ControlUnreadable, ValueError, TypeError, AttributeError, KeyError)
_SHAPE = (ValueError, TypeError, KeyError, AttributeError)
_UNCLEAN = " (the state database did not close cleanly)"
_NO_PROPS = " (the open proposals could not be read)"
# Board writers run one at a time (serve.py threads): every action reads its controls and then
# appends, so two parallel clicks would both pass the check. Held from the store open to its
# close. The CLI-versus-board race is unchanged (0069 review I1).
_LOCK = threading.Lock()


class _Bad(Exception):
    """A malformed request: HTTP 400 naming the field (a fixed name, never a value)."""


def _back(form: dict[str, str]) -> str:
    """The form's own page (`/`, `/hosts`, `/hosts/<id>`, `/proposals`, `/setup`,
    `/observation`), else `/` (0069 r4; `/setup` since 0075 r4, `/observation` since 0076 r4)."""
    raw = form.get("back")
    m = _BACK.match(raw) if isinstance(raw, str) else None
    if m is None or (m["id"] is not None and HOST_ID_RE.fullmatch(m["id"]) is None):
        return "/"
    return raw


def _ids(form: dict[str, str]) -> list[int]:
    """The chosen proposal ids (0070 r4); a bad set is _Bad("ids"), before any read."""
    if (got := _ap.ids(form)) is None:
        raise _Bad("ids")
    return got


def _fields(name: str, form: dict[str, str]) -> tuple[dict[str, str], list[int], actions.Who]:
    """The action's fields, its ids and who/why, checked with no read at all; else _Bad."""
    if name not in ACTIONS:
        raise _Bad("action")
    out: dict[str, str] = {}
    for f in ACTIONS[name]:
        v = form.get(f)
        if not isinstance(v, str) or not _FIELD_OK[f](v):
            raise _Bad(f)
        out[f] = v
    chosen = _ids(form) if name in ("proposals_approve", "proposals_reject") else []
    by, reason = (v.strip() if isinstance(v := form.get(k), str) else v for k in ("by", "reason"))
    if (bad := actions.check_who(by, reason)) is not None:
        raise _Bad(bad)
    try:
        return out, chosen, actions.Who(by, reason)  # type: ignore[arg-type]
    except ValueError as e:  # Who re-checks itself: the field name only
        raise _Bad(e.args[0] if e.args and e.args[0] in ("by", "reason") else "by") from None


def _call(name: str, f: dict[str, str], store, cfg, now: datetime, who) -> actions.Result:
    via = "board"
    if name in ("kill_set", "kill_clear"):
        return actions.kill(store, "set" if name == "kill_set" else "clear", who, via)
    if name == "pause_set":
        return actions.pause_set(store, cfg, f["host"], actions.PAUSE_FOR[f["for"]], now, who, via)
    if name == "pause_release":
        return actions.pause_release(store, cfg, f["host"], now, who, via)
    if name == "hold_release":
        return actions.hold_release(store, f["host"], who, via)
    if name == "needs_human_ack":
        return actions.needs_human_ack(store, f["host"], f["tag"], who, via)
    if name == "pkg_hold_set":
        for_ = actions.PKG_HOLD_FOR[f["hold_for"]]
        return actions.pkg_hold_set(store, cfg, f["host"], f["tree"], f["name"], for_, now,
                                    who, via)  # fmt: skip
    if name == "pkg_hold_release":
        return actions.pkg_hold_release(store, cfg, f["host"], f["tree"], f["name"], now, who, via)
    if name == "bad_release_release":
        return actions.bad_release_release(store, f["kind"], f["name"], f["version"], who, via)
    return actions.breaker_resume(store, cfg, now, who, via)


def _done(name: str, f: dict[str, str], out: dict) -> str:
    """A short summary of what changed, built from the action's own result."""
    host = f.get("host", "")
    text = {
        "kill_set": "kill switch set",
        "kill_clear": "kill switch cleared",
        "pause_set": f"paused {host} until {out.get('until')}",
        "pause_release": f"released the pause of {host}",
        "hold_release": f"released the hold of {host}",
        "needs_human_ack": f"acked {f.get('tag')} on {host}",
        "breaker_resume": "breaker resumed",
        "pkg_hold_set": f"package hold on {out.get('package')} in {host} {f.get('tree')} "
        f"until {out.get('until')}",
        "pkg_hold_release": f"released the package hold on {out.get('released')} in {host} "
        f"{f.get('tree')}",
        "bad_release_release": f"released the bad release {out.get('released')} ({f.get('kind')})",
    }[name]
    if still := out.get("config_pause_still_holds_until"):
        text += f"; the config pause still holds until {still}"
    if note := out.get("note"):
        text += f"; {note}"
    return f"done: {text}"


def _why(e: BaseException) -> str:
    """A value-free cannot-tell reason: the exception's type, never its text (0068 r7)."""
    if isinstance(e, CannotTell):
        return str(e)
    if isinstance(e, ControlUnreadable):
        return f"ControlUnreadable: ledger row {e.row_id}"
    if _ap.busy(e):
        return "the state database is busy; try again"
    if isinstance(e, READ_ERRORS):
        return _reason(e)
    if isinstance(e, _SHAPE):
        return f"{type(e).__name__}: a stored row has an unexpected shape"
    return f"{type(e).__name__}: an unexpected error"


def _closed(store) -> bool:
    """Close the store; False when the close itself failed (the caller says so, 0021)."""
    try:
        store.close()
    except Exception:  # noqa: BLE001 - reported as a suffix, never as "cannot tell"
        return False
    return True


def _configured(cfg, f: dict[str, str]) -> None:
    """The posted host, and its tree, are in the config; else _Bad."""
    if "host" in f and all(h.id != f["host"] for h in cfg.hosts):
        raise _Bad("host")  # a host not in the config is a malformed request (0069 r4)
    if "tree" in f and f["tree"] != APT_TREE:  # 0081 r4: a configured tree of that host
        h = next(h for h in cfg.hosts if h.id == f["host"])
        if all(t.path != f["tree"] for t in h.trees):
            raise _Bad("tree")


def _act(ctx, name: str, f: dict[str, str], chosen: list[int], who, now: datetime) -> tuple:
    """(outcome, message, cfg or None, the proposals open before the action). One store, one
    action call, the store always closed."""
    try:
        _, cfg = load_live(ctx.config_dir)  # read-only: first
    except (CannotTell, *READ_ERRORS, *_UNEXPECTED) as e:
        return "cannot tell", f"cannot tell: {_why(e)}", None, []
    # final review M3: a package hold whose tree or host left the config is still released;
    # the action itself accepts only the exact open package hold of such a scope
    if name != "pkg_hold_release":
        _configured(cfg, f)
    if bad := check_state(ctx.state, ctx.config_dir, busy_timeout=BOARD_BUSY_TIMEOUT):
        return "cannot tell", f"cannot tell: {_state_reason(bad)}", cfg, []
    if name in _ob.NO_LOCK:  # a network send never holds the writer lock (B8 fix round 1, M3)
        try:
            r = _ob.call(name, f, None, ctx, cfg, who)
        except Exception as e:  # noqa: BLE001 - the type only
            return "cannot tell", f"cannot tell: {_why(e)}", cfg, []
        outcome, msg = _ob.outcome(name, r)
        return outcome, msg, cfg, []
    props: list = []
    with _LOCK:
        try:
            store = ctx.open_store(ctx.state)
        except (CannotTell, *READ_ERRORS, *_UNEXPECTED) as e:
            return "cannot tell", f"cannot tell: {_why(e)}", cfg, []
        before, called, no_props = None, False, ""
        try:
            try:  # a pre-read failure: no action, cannot tell, no suffix (before stays None)
                try:
                    props = store.open_proposals()  # the message's redactor (0070 r2)
                except Exception:  # any failure (0070 r2); control needs no props
                    if name in _ap.NAMES:
                        raise
                    props, no_props = [], _NO_PROPS  # config-only redaction
                before = store.ledger_last_id()
                called = True
                if name in _ap.NAMES:
                    r = _ap.call(name, f, chosen, store, ctx, cfg, who)
                elif name in _ao.NAMES:
                    r = _ao.call(name, f, store, cfg, who, now)
                elif name in _ah.NAMES:
                    r = _ah.call(name, f, store, ctx, who)
                elif name in _ob.NAMES:
                    r = _ob.call(name, f, store, ctx, cfg, who)
                else:
                    r = _call(name, f, store, cfg, now, who)
                late = _after(store, before) if name in _ap.NAMES and r.code == 4 else ""
            except Exception as e:  # noqa: BLE001 - any failure: the type only, and did it write?
                late = _after(store, before)
                if called and name == "proposals_approve" and not _ap.lock_wait_only(e, ctx, f):
                    return "cannot tell", _ap.MAY_EXIST + late, cfg, props  # 0070 r5, C1, M2
                return "cannot tell", f"cannot tell: {_why(e)}{late}", cfg, props
        finally:
            clean = _closed(store)
    tail = ("" if clean else _UNCLEAN) + no_props  # the action returned: its outcome stands
    if name in _ap.NAMES:
        outcome, msg = _ap.outcome(name, chosen, r, props, f)
        return outcome, msg + late + tail, cfg, props
    if name in _ao.NAMES:
        outcome, msg = _ao.outcome(r)
        return outcome, msg + tail, cfg, props
    if name in _ah.NAMES:
        outcome, msg = _ah.outcome(r)
        return outcome, msg + tail, cfg, props
    if name in _ob.NAMES:
        outcome, msg = _ob.outcome(name, r)
        return outcome, msg + tail, cfg, props
    if r.code == 0 and isinstance(r.out, dict):
        return "done", _done(name, f, r.out) + tail, cfg, props
    return "refused", f"refused: {r.out}{tail}", cfg, props


def _after(store, before: int | None) -> str:
    """'' when the ledger provably did not grow (nothing written), else a warning: a failure
    after the write must never read as 'nothing was written' (0021)."""
    if before is None:
        return ""
    try:
        grew = store.ledger_last_id() != before
    except Exception:  # noqa: BLE001 - cannot re-read: say so
        grew = True
    if not grew:
        return ""
    return " (the action may have been recorded; reload the page to see)"


def _log(name: str, outcome: str) -> None:
    shown = name if name in ACTIONS else "unknown"
    sys.stderr.write(f"board: action {shown} {outcome}\n")


def handle(ctx, session, name: str, form: dict[str, str], now: datetime) -> _Resp:
    """One `POST /act/<name>` after the app's Origin, session and CSRF checks."""
    # has_version first (unlike the pages): an action must refuse before it reads anything else
    if name != "import":  # no config version: refused before any field check (0073 r11)
        try:
            missing = not has_version(ctx.config_dir)
        except OSError:  # cannot tell: the normal path reports it
            missing = False
        if missing:
            ctx.sessions.say(session.token, NOT_SET_UP_ACTION)
            _log(name, "refused")
            return _redirect(_back(form))
    try:
        f, chosen, who = _fields(name, form)
        outcome, msg, cfg, props = _act(ctx, name, f, chosen, who, now)
    except _Bad as e:
        _log(name, "bad request")
        body = f"<p>bad request: {html.esc(e.args[0])}</p>"
        return _Resp(400, html.page("Bad request", body, session.csrf))
    redact = _redact.build(cfg, ctx, props) if cfg is not None else _redact.paths_only(ctx)
    ctx.sessions.say(session.token, redact.free(msg))  # free text (0068 r7)
    _log(name, outcome)
    return _redirect(_back(form))
