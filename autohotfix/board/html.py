# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Board HTML helpers: escaping, layout, tables (decisions 0067 r6, 0068 r6).

No script tag or inline handler is ever emitted: the CSP allows only same-origin styles.
"""

from __future__ import annotations

import html as _html
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from autohotfix import SOURCE_URL
from autohotfix._text import safe

NAV = (("/", "Home"), ("/hosts", "Hosts"), ("/runs", "Runs"), ("/about", "About"))


_REDACT: ContextVar[Callable[[str], str] | None] = ContextVar("board_redact", default=None)


@contextmanager
def redacting(fn: Callable[[str], str]) -> Iterator[None]:
    """For the duration of one request, `esc` passes every value through `fn` first."""
    token = _REDACT.set(fn)
    try:
        yield
    finally:
        _REDACT.reset(token)


def esc(value: object) -> str:
    """The request's redaction (no address or appliance path, 0068 r7), then invisible and
    direction-changing characters made visible, then HTML-escaped. Every page value goes
    through here, so the redaction cannot be forgotten by a page."""
    text = str(value)
    if (redact := _REDACT.get()) is not None:
        text = redact(text)
    return _html.escape(safe(text), quote=True)


def table(headers: list[str], rows: list[list[object]]) -> str:
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{esc(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def page(title: str, body: str, csrf: str | None, message: str | None = None) -> str:
    """The layout. ``body`` is trusted HTML the caller built with esc(); ``csrf`` shows logout;
    ``message`` is the session's one-shot action result (0069 r4), escaped, at the top."""
    nav = "".join(f'<a href="{href}">{esc(label)}</a>' for href, label in NAV)
    if csrf is not None:
        nav += (
            '<form method="post" action="/logout">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            '<button type="submit">Log out</button></form>'
        )
    note = f'<p class="message" role="status">{esc(message)}</p>' if message else ""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{esc(title)} - autohotfix</title>"
        '<link rel="stylesheet" href="/static/board.css"></head><body>'
        f"<header><nav>{nav}</nav></header><main>{note}<h1>{esc(title)}</h1>{body}</main>"
        f'<footer><a href="{esc(SOURCE_URL)}">Source</a></footer></body></html>'
    )


def cannot_tell(reason: str) -> str:
    return page("Cannot tell", f'<p class="cannot-tell">cannot tell: {esc(reason)}</p>', None)


def login_form(token: str, error: str = "") -> str:
    err = f"<p>{esc(error)}</p>" if error else ""
    return page(
        "Log in",
        f'{err}<form method="post" action="/login">'
        f'<input type="hidden" name="csrf" value="{esc(token)}">'
        '<label>Password <input type="password" name="password" autocomplete="current-password">'
        '</label> <button type="submit">Log in</button></form>',
        None,
    )


def set_password_page() -> str:
    return page(
        "Set a password",
        "<p>No admin password is set. On this host run <code>autohotfix board passwd</code>, "
        "then reload this page.</p>",
        None,
    )
