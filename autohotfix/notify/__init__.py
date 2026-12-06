# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Alerts: a failure or a stopped writer that a person must know about (decision 0061).

An `Alert` is derived from the ledger and the controls on every pass (`alerts.open_alerts`);
nothing about it is stored except what was sent (0063). `build` is the one place an alert's
text is made: every recorded text passes `_text.safe`, the title is at most `TITLE_MAX`
characters and the body at most `BODY_MAX`. The body always ends with the command that
closes the alert; a long reason is shortened so that command is never cut off.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from autohotfix._text import safe

TITLE_MAX = 200
BODY_MAX = 2000
Priority = Literal["urgent", "high", "default", "low"]
_CUT = "…"


@dataclass(frozen=True)
class Alert:
    key: str
    title: str
    body: str
    since: str
    priority: Priority


def _cap(s: str, n: int) -> str:
    return s if len(s) <= n else s[: max(n - len(_CUT), 0)] + _CUT


def build(
    key: str, what: str, host: str, reason: str, since: str, close: str, priority: Priority
) -> Alert:
    """`autohotfix: <what> <host>` (host may be ""), and a body of reason, since, close."""
    title = _cap(safe(f"autohotfix: {what} {host}".rstrip()), TITLE_MAX)
    tail = f"\nsince: {safe(since)}\nclose: {safe(close)}"
    head = "reason: "
    body = head + _cap(safe(reason), max(BODY_MAX - len(head) - len(tail), 0)) + tail
    return Alert(key, title, _cap(body, BODY_MAX), safe(since), priority)
