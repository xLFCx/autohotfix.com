# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/reboot_now` and `POST /act/revert` (launch review B8; decisions 0049 r10, 0027 and
0069 as amended 2026-12-05): the host page's Reboot and Revert buttons, for a machine with no CLI.

Each calls the CLI command's own function, looked up at call time (one spy fakes both paths):
`_cli_reboot.reboot_one` (what `autohotfix reboot` runs: the host lock, the window, the
self-guard, the safety net, the `change_started`/`change_reboot` rows with the person's
{by, reason, outside_window, via} as waivers) and `_cli_revert._show` then `_cli_revert._locked`
(what `revert show` and `revert apply` run: the snapshot re-selected, the guest re-proven, the
host hold written FIRST, then `snapshot_revert` {.., via}). The board's keys dir, known_hosts and
secrets dir stand in for the CLI's flags, so both need the serve flags (404 without, as import).

The app has already checked the Host, the Origin, the session, the serve flags, the setup lock
(taken without blocking: one setup job at a time), the body and the CSRF token. Here, in order:

1. Every field with no read (400 naming it, never its value): `host`, who and why; for a reboot
   `outside` (no/yes, the CLI's `--outside-window`); for a revert `snapshot` (one line),
   `confirm` and `unreachable` (no/yes, `--target-unreachable`).
2. The live config (an unknown host is 400) and the writable state check (else "cannot tell").
3. The refusals the CLI makes before anything is sent, synchronously, with the CLI's own text:
   a reboot of an unapproved host, of a `reboot: never` host, or outside the reboot window
   without `outside`; a revert whose snapshot `revert show` refuses (not a recorded complete
   snapshot of the host, a backup net, a changed config), or whose `confirm` is not the snapshot
   name exactly (0027: the page says what is lost, and the person types the name).
4. The CLI function runs in the background (`ctx.background`): a reboot waits up to 15 minutes
   for the host to come back, longer than a browser waits. The 303 says it started; the outcome
   replaces the message when it ends (the next page shows it), and is in the host's rows.

One log line per step, naming the action and the outcome only (0069 r6).
"""

from __future__ import annotations

import argparse
import importlib
import sys
from datetime import datetime

from autohotfix import actions
from autohotfix._ids import HOST_ID_RE
from autohotfix.board import _act, _redact, html
from autohotfix.board._import_body import ImportForm
from autohotfix.board._reasons import _state_reason
from autohotfix.board.app import BOARD_BUSY_TIMEOUT, _live_or_none, _redirect, _Resp
from autohotfix.config.window import in_window
from autohotfix.state.check import check_state

MAX_BODY = 4096
CONFIRM = "type the snapshot name exactly to confirm the revert (decision 0027)"
REBOOT_STARTED = "reboot of {} started: the result shows here when it ends (up to about 20 minutes)"
REVERT_STARTED = "revert of {} to {} started: the result shows here when it ends"


class _Bad(Exception):
    """A malformed request: HTTP 400 naming the field (a fixed text, never a value)."""


def _one(form: ImportForm, name: str) -> str:
    v = form.fields.get(name, [])
    if len(v) != 1:
        raise _Bad(name)
    return v[0]


def _yes_no(form: ImportForm, name: str) -> bool:
    v = _one(form, name)
    if v not in ("no", "yes"):
        raise _Bad(name)
    return v == "yes"


def _who(form: ImportForm) -> actions.Who:
    f = form.fields
    by, reason = (v[0].strip() if len(v := f.get(k, [])) == 1 else None for k in ("by", "reason"))
    if (bad := actions.check_who(by, reason)) is not None:
        raise _Bad(bad)
    return actions.Who(by, reason)  # type: ignore[arg-type]


def _fields(name: str, form: ImportForm) -> tuple[str, dict, actions.Who]:
    host = _one(form, "host")
    if not HOST_ID_RE.fullmatch(host):
        raise _Bad("host")
    extra: dict = {}
    if name == "reboot_now":
        extra["outside"] = _yes_no(form, "outside")
    else:
        snap = _one(form, "snapshot")
        if not snap or len(snap) > 200 or not snap.isprintable() or snap != snap.strip():
            raise _Bad("snapshot")
        extra["snapshot"] = snap
        extra["confirm"] = _one(form, "confirm").strip()
        extra["unreachable"] = _yes_no(form, "unreachable")
    return host, extra, _who(form)


def _cli(module: str):
    return importlib.import_module(f"autohotfix.{module}")


def _reboot_args(ctx) -> argparse.Namespace:
    """`autohotfix reboot`'s run flags, from the board's own paths."""
    imp = ctx.importer
    return argparse.Namespace(config_dir=ctx.config_dir, state=ctx.state, key=None,
                              keys_dir=imp.keys_dir, known_hosts=imp.known_hosts,
                              secrets_dir=ctx.secrets_dir)  # fmt: skip


def _revert_args(ctx, host: str, extra: dict, who: actions.Who) -> argparse.Namespace:
    """`autohotfix revert apply`'s flags, from the board's own paths and the form."""
    imp = ctx.importer
    return argparse.Namespace(
        state=ctx.state, config_dir=ctx.config_dir, host=host, snapshot=extra["snapshot"],
        secrets_dir=ctx.secrets_dir, known_hosts=imp.known_hosts, key=None,
        keys_dir=imp.keys_dir, confirm=extra["confirm"], by=who.by, reason=who.reason,
        target_unreachable=extra["unreachable"], via="board",
    )  # fmt: skip


def _reboot_refusal(cfg, host, outside: bool, now: datetime) -> str | None:
    """The refusals `reboot_one` makes before reading anything, in its order and words."""
    cr = _cli("_cli_reboot")
    if not host.approved:
        return f"host {host.id} is not approved"
    if host.reboot == "never":
        return f"{cr.NEVER} ({host.id}) (decision 0049 rule 3)"
    if not outside and not in_window(host.windows, "reboot", now):
        return "outside the reboot window: tick 'outside the window' to reboot now (recorded)"
    return None


def _do_reboot(ctx, host_id: str, outside: bool, who: actions.Who) -> tuple[str, str]:
    cr = _cli("_cli_reboot")
    try:
        rctx = _cli("_cli_run")._ctx(_reboot_args(ctx))
        code, out = cr.reboot_one(rctx, host_id, who.by, who.reason, outside, via="board")
    except cr._Refused as e:
        return "refused", f"reboot {host_id}: refused: {e}"
    except Exception as e:  # noqa: BLE001 - the type only: its text may carry anything
        return "cannot tell", f"reboot {host_id}: cannot tell: {type(e).__name__}"
    row = out.get("row") or {}
    word = {0: "done", 1: "failed"}.get(code, "did not run")
    why = row.get("why") or out.get("outcome")
    return word, f"reboot {host_id}: {out.get('outcome')}: {why}"


def _do_revert(a: argparse.Namespace) -> tuple[str, str]:
    cv = _cli("_cli_revert")
    head = f"revert {a.host} to {a.snapshot}"
    try:
        code, out = cv._locked(a)
    except cv.Refused as e:
        return "refused", f"{head}: refused: {_board_words(str(e))}"
    except Exception as e:  # noqa: BLE001 - the type only (the CLI says "details withheld")
        if getattr(a, "sent", False):
            return "failed", f"{head}: failed ({type(e).__name__}); the host stays held"
        return "refused", f"{head}: did not run ({type(e).__name__}); nothing reverted"
    if code == 0:
        return "done", f"{head}: done; {out['hold']}"
    return "failed", f"{head}: failed; the host stays held: see its rows"


_FLAG = "add --target-unreachable"
_BOX = "choose 'the host does not answer' on the Revert form"


def _board_words(text: str) -> str:
    """The CLI's refusal with its flag named as the board's own field."""
    return text.replace(_FLAG, _BOX)


def handle(ctx, session, name: str, form: ImportForm, now: datetime) -> _Resp:
    """One `POST /act/reboot_now` or `/act/revert` after the app's gates."""
    try:
        hid, extra, who = _fields(name, form)
        try:
            cfg = _live_or_none(ctx.config_dir)
        except Exception as e:  # noqa: BLE001 - value-free reason only (0068 r7)
            return _say(ctx, session, name, "cannot tell", f"cannot tell: {_act._why(e)}")
        if cfg is None:
            return _say(ctx, session, name, "refused", "refused: no config version")
        host = next((h for h in cfg.hosts if h.id == hid), None)
        if host is None:
            raise _Bad("host")
    except _Bad as e:
        _log(name, "bad request")
        body = f"<p>bad request: {html.esc(e.args[0])}</p>"
        return _Resp(400, html.page("Bad request", body, session.csrf))
    back = f"/hosts/{hid}"
    if bad := check_state(ctx.state, ctx.config_dir, busy_timeout=BOARD_BUSY_TIMEOUT):
        return _say(ctx, session, name, "cannot tell", f"cannot tell: {_state_reason(bad)}",
                    cfg, back)  # fmt: skip
    if name == "reboot_now":
        if why := _reboot_refusal(cfg, host, extra["outside"], ctx.clock()):
            return _say(ctx, session, name, "refused", f"reboot {hid}: refused: {why}", cfg, back)

        def job() -> tuple[str, str]:
            return _do_reboot(ctx, hid, extra["outside"], who)

        started = REBOOT_STARTED.format(hid)
    else:
        a = _revert_args(ctx, hid, extra, who)
        if refused := _revert_refusal(a):
            return _say(ctx, session, name, "refused", refused, cfg, back)

        def job() -> tuple[str, str]:
            return _do_revert(a)

        started = REVERT_STARTED.format(hid, extra["snapshot"])
    token, redact = session.token, _redact.build(cfg, ctx)

    def run() -> None:
        try:
            outcome, msg = job()
        except BaseException as e:  # noqa: BLE001 - a background job never raises
            outcome, msg = "cannot tell", f"{name}: cannot tell: {type(e).__name__}"
        ctx.sessions.say(token, redact.free(msg))
        _log(name, outcome)

    _log(name, "started")
    ctx.sessions.say(token, redact.free(started))
    ctx.background(run)
    return _redirect(back)


def _revert_refusal(a: argparse.Namespace) -> str | None:
    """`revert show`'s own refusals (read-only), then the confirmation; None to go ahead."""
    cv = _cli("_cli_revert")
    head = f"revert {a.host} to {a.snapshot}"
    try:
        cv._show(a)
    except cv.Refused as e:
        return f"{head}: refused: {e}"
    except Exception as e:  # noqa: BLE001 - ConfigError or a store error: the type only
        return f"{head}: cannot tell: {type(e).__name__}"
    if a.confirm != a.snapshot:  # `_locked` checks it again with the CLI's words
        return f"{head}: refused: {CONFIRM}"
    return None


def _say(ctx, session, name: str, outcome: str, msg: str, cfg=None, back: str = "/hosts") -> _Resp:
    redact = _redact.build(cfg, ctx) if cfg is not None else _redact.paths_only(ctx)
    ctx.sessions.say(session.token, redact.free(msg))
    _log(name, outcome)
    return _redirect(back)


def _log(name: str, outcome: str) -> None:
    sys.stderr.write(f"board: {name} {outcome}\n")
