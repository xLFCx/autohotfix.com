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

from autohotfix import SOURCE_URL, __version__
from autohotfix._text import safe
from autohotfix.actions import PAUSE_FOR, PKG_HOLD_FOR
from autohotfix.board._redact import Redactors

NAV = (
    ("/", "Home"),
    ("/setup", "Setup"),
    ("/hosts", "Hosts"),
    ("/workers", "Workers"),
    ("/observation", "Observation"),
    ("/activity", "Activity"),
    ("/runs", "Runs"),
    ("/proposals", "Proposals"),
    ("/about", "About"),
)


# The brand mark (the site's mark.svg), inline: the CSP's img-src allows no data: URI, and
# presentation attributes are not style attributes. The underscore is the caret.
MARK = (
    '<svg class="mark" width="28" height="28" viewBox="0 0 32 32" aria-hidden="true" '
    'focusable="false" fill="none" stroke="#3ddc97" stroke-width="2.5" stroke-linecap="round" '
    'stroke-linejoin="round"><rect x="1.25" y="1.25" width="29.5" height="29.5" rx="6"/>'
    '<path d="M8 11 l6 5 -6 5"/><path class="caret" d="M16 22 h8"/></svg>'
)


_REDACT: ContextVar[Redactors | None] = ContextVar("board_redact", default=None)


@contextmanager
def redacting(fn: Redactors | Callable[[str], str]) -> Iterator[None]:
    """For the duration of one request, `esc` passes every value through `fn.default` and
    `free` through `fn.free` first (a plain function serves as both)."""
    token = _REDACT.set(fn if isinstance(fn, Redactors) else Redactors(fn, fn))
    try:
        yield
    finally:
        _REDACT.reset(token)


def current_redactor() -> Redactors | None:
    """The redactors of the request being rendered, or None outside one."""
    return _REDACT.get()


class Free:
    """A free-text value (a why, a reason, a message) handed to `table` or `esc`: it is
    escaped exactly once, by `free`. It has no `str()`, so it cannot be put into HTML
    without that escaping (an f-string or a join of it raises)."""

    __slots__ = ("value",)

    def __init__(self, value: object) -> None:
        self.value = value

    def __str__(self) -> str:
        raise TypeError("a Free value is rendered with html.esc or html.free only")


class Shown:
    """A value the board shows as it is (decision 0072 r3): HTML-escaped and made visible, never
    address-redacted. Only `board/page_setup.py` makes one. No `str()`, like `Free`."""

    __slots__ = ("value",)

    def __init__(self, value: object) -> None:
        self.value = value

    def __str__(self) -> str:
        raise TypeError("a Shown value is rendered with html.esc only")


def _render(text: str, pick: Callable[[Redactors], Callable[[str], str]]) -> str:
    if (r := _REDACT.get()) is not None:
        text = pick(r)(text)
    return _html.escape(safe(text), quote=True)


def esc(value: object) -> str:
    """The request's redaction (no address or appliance path, 0068 r7), then invisible and
    direction-changing characters made visible, then HTML-escaped. Every page value goes
    through here, so the redaction cannot be forgotten by a page. A `Free` value gets the
    free-text redaction instead (see `free`)."""
    if isinstance(value, Free):
        return free(value.value)
    if isinstance(value, Shown):
        return _html.escape(safe(str(value.value)), quote=True)
    return _render(str(value), lambda r: r.default)


def free(value: object) -> str:
    """A why, reason or message: the full redaction, single-label addresses included
    (0068 r7, N1), then the same escaping as `esc`."""
    if isinstance(value, Free):
        value = value.value
    return _render(str(value), lambda r: r.free)


def table(headers: list[str], rows: list[list[object]]) -> str:
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{esc(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


_PAUSE_TEXT = {"1h": "1 hour", "4h": "4 hours", "24h": "24 hours", "7d": "7 days"}
_PAUSE_LABELS = tuple((k, _PAUSE_TEXT.get(k, k)) for k in PAUSE_FOR)
_HOLD_TEXT = {"1d": "1 day", "7d": "7 days", "14d": "14 days", "30d": "30 days"}
_HOLD_LABELS = tuple((k, _HOLD_TEXT.get(k, k)) for k in PKG_HOLD_FOR)


_BOX = 'type="text" required maxlength="200" autocomplete="off"'
# The required who and why of every action form (0069 r3), never prefilled.
WHO_INPUTS = (
    f'<label>by <input name="by" {_BOX}></label> <label>why <input name="reason" {_BOX}></label> '
)


def attr(value: object) -> str:
    """A machine field's attribute value: HTML-escaped only, never redacted. These are
    regex-validated ids, tags, action names and tokens; redaction would rewrite a host id
    that equals its address and the form would post the wrong value (0068 r7)."""
    return _html.escape(str(value), quote=True)


def action_form(
    name: str,
    fields: dict[str, str],
    label: str,
    csrf: str,
    back: str,
    pause_choice: bool = False,
    hold_choice: bool = False,
) -> str:
    """One `POST /act/<name>` form (decision 0069 r1): hidden fixed fields, csrf and back,
    required by/reason inputs (never prefilled), and for a pause or a package hold (0081 r4,
    at most 30 days) a length `<select>`.
    Every attribute value goes through `attr` and the label through `esc`; no script is involved."""
    hidden = "".join(
        f'<input type="hidden" name="{attr(k)}" value="{attr(v)}">'
        for k, v in {**fields, "csrf": csrf, "back": back}.items()
    )
    length = ""
    if pause_choice:
        opts = "".join(f'<option value="{k}">{t}</option>' for k, t in _PAUSE_LABELS)
        length = f'<label>for <select name="for">{opts}</select></label> '
    elif hold_choice:
        opts = "".join(f'<option value="{k}">{t}</option>' for k, t in _HOLD_LABELS)
        length = f'<label>for (at most 30 days) <select name="hold_for">{opts}</select></label> '
    return (
        f'<form class="act" method="post" action="/act/{attr(name)}">{hidden}{length}'
        f'{WHO_INPUTS}<button type="submit">{esc(label)}</button></form>'
    )


def page(
    title: str,
    body: str,
    csrf: str | None,
    message: str | None = None,
    door: bool = False,
    refresh: int | None = None,
) -> str:
    """The layout. ``body`` is trusted HTML the caller built with esc(); ``csrf`` shows logout;
    ``message`` is the session's one-shot action result (0069 r4), escaped, at the top.
    ``door`` is the narrow, nav-less layout of the pages before login (log in, claim).
    ``refresh`` (seconds) adds a meta refresh: Activity's follow (0081 r1), no script."""
    brand = f'<a class="brand" href="/">{MARK}<span>autohotfix</span></a>'
    if door:
        head = f'<header class="door-head">{brand}</header>'
    else:
        nav = "".join(f'<a href="{href}">{esc(label)}</a>' for href, label in NAV)
        if csrf is not None:
            nav += (
                '<form method="post" action="/logout">'
                f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                '<button type="submit">Log out</button></form>'
            )
        head = f'<header class="bar">{brand}<nav aria-label="Board">{nav}</nav></header>'
    note = f'<p class="message" role="status">{free(message)}</p>' if message else ""
    follow = f'<meta http-equiv="refresh" content="{int(refresh):d}">' if refresh else ""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="dark">'
        f"{follow}"
        f"<title>{esc(title)} - autohotfix</title>"
        '<link rel="stylesheet" href="/static/board.css">'
        '<link rel="icon" type="image/svg+xml" href="/static/mark.svg"></head>'
        f'<body class="{"door" if door else "board"}">'
        f"{head}<main>{note}<h1>{esc(title)}</h1>{body}</main>"
        f"<footer><p>autohotfix {esc(__version__)}, free software under the AGPL-3.0. "
        f'<a href="{esc(SOURCE_URL)}">Source</a></p></footer></body></html>'
    )


def cannot_tell(reason: str) -> str:
    return page("Cannot tell", f'<p class="cannot-tell">cannot tell: {esc(reason)}</p>', None)


def login_form(token: str, error: str = "") -> str:
    err = f'<p class="message error" role="alert">{esc(error)}</p>' if error else ""
    return page(
        "Log in",
        f'<p class="lede">The admin password for this appliance.</p>{err}'
        f'<form class="door-form" method="post" action="/login">'
        f'<input type="hidden" name="csrf" value="{esc(token)}">'
        '<label>Password <input type="password" name="password" required '
        'autocomplete="current-password" autofocus></label>'
        '<button class="primary" type="submit">Log in</button></form>',
        None,
        door=True,
    )


def set_password_page() -> str:
    """The tunnel's no-password page (0067 r1, 0078 r1): it points at the console, never a form."""
    return page(
        "Set a password",
        "<p>No admin password is set. On the appliance's console choose [R], or on this host "
        "run <code>autohotfix board passwd</code>.</p>",
        None,
        door=True,
    )


def claim_page(token: str, error: str = "") -> str:
    """The front's claim form (0078 r1): the console's code and a new password twice. Nothing
    typed is ever echoed back; ``token`` is the one-use pre-login token (the CSRF stand-in)."""
    from autohotfix.board import auth  # the one minimum (carry M5)

    err = f'<p class="message error" role="alert">{esc(error)}</p>' if error else ""
    pw = 'type="password" required autocomplete="new-password"'
    return page(
        "Claim this appliance",
        f"{err}<p>Type the claim code shown on the appliance's console and choose the admin "
        f"password (at least {auth.MIN_LEN:d} characters).</p>"
        f'<form class="door-form" method="post" action="/claim">'
        f'<input type="hidden" name="token" value="{attr(token)}">'
        '<label>Claim code <input type="text" name="code" required maxlength="20" '
        'autocomplete="off" spellcheck="false" autofocus></label>'
        f'<label>New password <input name="password" {pw}></label>'
        f'<label>Repeat it <input name="password2" {pw}></label>'
        '<button class="primary" type="submit">Claim</button></form>',
        None,
        door=True,
    )


LIMITED_TITLE = "Too many tries"


def limited_page() -> str:
    """nginx's own answer when its login and claim limit trips (0077 r2, launch review r9 I2): the
    board never sees that request, so nginx_conf puts this page into the config. It is plain
    text to nginx: no quote, backslash or dollar sign (a variable), which render() asserts."""
    return page(
        LIMITED_TITLE,
        "<p>Too many log-in or claim attempts came from your address. Wait a minute, then "
        '<a href="/login">try again</a>.</p>',
        None,
        door=True,
    )


def claim_not_ready_page() -> str:
    """The front with no password and no claim code yet (0078 r1): no form."""
    return page(
        "Not ready",
        "<p>This appliance is not ready to claim: read the claim code on the appliance's "
        "console.</p>",
        None,
        door=True,
    )
