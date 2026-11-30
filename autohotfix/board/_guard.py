# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Page data reads that cannot tell become CannotTell, value-free (decisions 0021, 0068 r6 r7),
and the request's cookies. It imports the app only when a read fails, so the app can import it."""

from __future__ import annotations

from collections.abc import Callable

from autohotfix.state.controls import ControlUnreadable


def _cookies(environ: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in environ.get("HTTP_COOKIE", "").split(";"):
        k, sep, v = part.strip().partition("=")
        if sep:
            out.setdefault(k, v)
    return out


def read[T](fn: Callable[[], T]) -> T:
    """Run a views.pages read. A control row that cannot be read names its type and ledger
    row id; any other malformed source names its type only: never the exception's text (a
    recorded value), never an empty page."""
    from autohotfix.board.app import CannotTell  # at call time: the app imports this module

    try:
        return fn()
    except ControlUnreadable as e:
        raise CannotTell(f"ControlUnreadable: ledger row {e.row_id}") from None
    except (ValueError, TypeError, AttributeError, RecursionError) as e:
        raise CannotTell(f"{type(e).__name__}: a stored row has an unexpected shape") from None
