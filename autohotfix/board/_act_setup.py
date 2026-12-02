# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What the slow Setup actions share (decision 0076 r6, r7): discover and inventory.

- `keep_going(ctx, t0)`: the shutdown stop event and the 600 s deadline (`_act_import.DEADLINE_S`),
  measured on `ctx.monotonic` from the handler's entry.
- `masked(text)`: every IPv4 address or CIDR as `<address>` (the redactor knows the configured
  addresses, not the ranges typed in a request).
- `say(ctx, session, msg)`: the session touched (the run may have taken minutes), the message
  masked and passed through the request's `free` redactor (0068 r7), then 303 to /setup.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from autohotfix.board import _act_import, _redact
from autohotfix.board.app import _live_or_none, _redirect, _Resp

BACK = "/setup"
# no boundary lookarounds: an address touching a letter, digit, `_` or `.` is masked too
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?")
_ADDRESS = "<address>"


def keep_going(ctx, t0: float) -> Callable[[], bool]:
    """False once the board is stopping or `DEADLINE_S` has passed since `t0`."""
    return lambda: not ctx.import_stop.is_set() and ctx.monotonic() - t0 < _act_import.DEADLINE_S


def masked(text: str) -> str:
    return _IPV4.sub(_ADDRESS, text)


def redactor(ctx) -> _redact.Redactors:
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


def say(ctx, session, msg: str) -> _Resp:
    ctx.sessions.touch(session.token)  # the run may have taken minutes (0076 r6)
    ctx.sessions.say(session.token, redactor(ctx).free(masked(msg)))  # free text (0068 r7)
    return _redirect(BACK)
