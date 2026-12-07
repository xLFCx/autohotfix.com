# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board WSGI app: routing, login, CSRF, headers, cannot-tell pages (decisions 0067, 0068 r6).

Route handlers (Tasks 7-8) register in ``ROUTES`` as ``handler(ctx, store, cfg, params) ->
(status, full_html)``. ``params`` holds the path parameters, ``"csrf"`` (the session token),
``"message"`` and ``"proposals"`` (open ones, read once per request). A handler that cannot read
its source raises ``CannotTell``.
"""

from __future__ import annotations

import hmac
import importlib
import json
import re
import sqlite3
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime
from importlib import resources
from pathlib import Path
from urllib.parse import parse_qs

from autohotfix._ids import HOST_ID_RE
from autohotfix._secret import SecretProblem
from autohotfix.board import _import_body, _redact, claim, html
from autohotfix.board._client import client_of
from autohotfix.board._guard import _cookies, read
from autohotfix.board._login import _HASH_SLOTS, _bad_form, _login_page, _post_login
from autohotfix.board._origin import _host_ok, _origin_ok, front_host_ok
from autohotfix.board._reasons import _reason, _state_reason

# read by board._login at call time (app.check_password), so tests can patch it here
from autohotfix.board.auth import (  # noqa: F401
    EXPIRED_TEXT,
    MIN_LEN,
    Sessions,
    check_password,
    password_stamp,
    read_password,
    valid_hash,
)
from autohotfix.board.serve import FRONT_KEY
from autohotfix.board.tls import CertProblem
from autohotfix.config.load import ConfigError
from autohotfix.config.model import Config
from autohotfix.config.write import has_version, load_live
from autohotfix.state.check import check_state
from autohotfix.state.readonly import StateTooOld, open_read_only
from autohotfix.state.store import Store

SESSION_COOKIE = "ahf_session"
LOGIN_COOKIE = "ahf_login"
COOKIE_FLAGS = "HttpOnly; Secure; SameSite=Strict; Path=/"
MAX_BODY, BOARD_BUSY_TIMEOUT = 4096, 2.0  # bytes; the board's lock wait, s (0069 r5)
CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)
HEADERS = [
    ("Content-Security-Policy", CSP),
    ("X-Content-Type-Options", "nosniff"),
    # same-origin, not no-referrer: under no-referrer a browser sends `Origin: null` on the board's
    # own form POSTs, which r5 refuses (0067 r6, amended 2026-12-04).
    ("Referrer-Policy", "same-origin"),
    ("Cache-Control", "no-store"),
]
_PARAMS = {"id": HOST_ID_RE, "n": re.compile(r"\A[0-9]{1,12}\Z")}
_REASONS = {
    200: "OK",
    303: "See Other",
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
}
_REASONS |= {413: "Payload Too Large", 429: "Too Many Requests", 500: "Internal Server Error"}
_REASONS |= {421: "Misdirected Request", 503: "Service Unavailable"}
NOT_SET_UP_ACTION = "not set up yet: import a host first"  # 0073 r11
_NO_CONFIG_PAGES = ("/setup", "/about")  # the pages that render with cfg=None (0073 r11)
READ_ERRORS = (ConfigError, StateTooOld, sqlite3.Error, OSError, SecretProblem)


def _lazy(module: str, fn: str) -> Callable:
    """A route that imports its page module on first use (the pages import CannotTell from here)."""

    def route(ctx, store, cfg, params):
        mod = importlib.import_module(f"autohotfix.board.{module}")
        return getattr(mod, fn)(ctx, store, cfg, params)

    return route


ROUTES: dict[str, Callable] = {
    "/": _lazy("page_home", "render"),
    "/hosts": _lazy("page_hosts", "render_list"),
    "/hosts/<id>": _lazy("page_hosts", "render_one"),
    "/runs": _lazy("page_runs", "render_list"),
    "/runs/<n>": _lazy("page_runs", "render_one"),
    "/proposals": _lazy("page_proposals", "render"),
    "/about": _lazy("page_about", "render"),
    "/observation": _lazy("page_observation", "render"),
    "/activity": _lazy("page_activity", "render"),
    "/workers": _lazy("page_workers", "render"),
    "/setup": _lazy("page_setup", "render"),
}


class CannotTell(Exception):
    """A source a page needs cannot be read: HTTP 503 'cannot tell', never an empty page."""


@dataclass(frozen=True)
class ImportCfg:
    """Where the import writes (decision 0073 r1): set when `--keys-dir` and `--known-hosts` are
    given with `--import-without-tls` or `--front-socket` (0077 r5). `tunnel_ok`: the tunnel
    (loopback) listener may offer the credential forms too, only with `--import-without-tls`."""

    keys_dir: Path
    known_hosts: Path
    tunnel_ok: bool = True


def _make_localrunner():
    """The CLI import's factory, looked up at call time (tests patch it on _cli_import)."""
    return importlib.import_module("autohotfix._cli_import")._make_localrunner()


def _start_thread(fn: Callable[[], None]) -> None:
    """Run a board job (a reboot or a revert, launch review B8) in a daemon thread."""
    threading.Thread(target=fn, name="board-job", daemon=True).start()


def _make_session(lr, addr, user, cred, kh):
    return importlib.import_module("autohotfix._cli_import")._make_session(lr, addr, user, cred, kh)


@dataclass
class BoardCtx:
    config_dir: Path
    state: Path
    secrets_dir: Path
    clock: Callable[[], datetime]
    sessions: Sessions
    open_store: Callable[[Path], Store] = lambda p: Store(p, busy_timeout=BOARD_BUSY_TIMEOUT)
    importer: ImportCfg | None = None  # None: no import form, POST /act/import is 404 (0073 r1)
    import_stop: threading.Event = field(default_factory=threading.Event)  # set on shutdown
    import_busy: threading.Lock = field(default_factory=threading.Lock)  # one import (0073 r6)
    cert_busy: threading.Lock = field(default_factory=threading.Lock)  # one cert read (0074 r8)
    hv_connect: Callable | None = None  # tests inject a fake; None means the real TLS (0074 r2)
    monotonic: Callable[[], float] = time.monotonic  # the hv_add probe's 90 s clock (0074 r4)
    make_localrunner: Callable = _make_localrunner
    make_session: Callable = _make_session
    # the certificate's SAN names and addresses (0077 r3): a tuple, or a callable that re-reads
    # them from the certificate file and raises CertProblem when it cannot (0078 r3)
    front_names: tuple[str, ...] | Callable[[], tuple[str, ...]] = ()
    # the appliance image's patch status file (0078 r8); None on every other install: no strip
    appliance_status: Path | None = None
    # this machine's addresses (launch review B3); None reads them with `ip` (_hostaccess.own)
    own_addresses: Callable[[], frozenset[str]] | None = None
    own_cache: list = field(default_factory=list)  # [monotonic, addresses] (M5, 10 s)
    # where the Reboot and Revert buttons run the CLI's function (launch review B8); tests run
    # it inline
    background: Callable[[Callable[[], None]], None] = _start_thread


def _match(path: str) -> dict[str, str] | None:
    """The validated path parameters of the first ROUTES key matching ``path``, else None."""
    segs = path.split("/")
    for pattern in ROUTES:
        want = pattern.split("/")
        if len(want) != len(segs):
            continue
        params: dict[str, str] = {}
        for w, s in zip(want, segs, strict=True):
            if w.startswith("<") and w.endswith(">"):
                rx = _PARAMS.get(w[1:-1])
                if rx is None or not rx.match(s):
                    break
                params[w[1:-1]] = s
            elif w != s:
                break
        else:
            params["_pattern"] = pattern
            return params
    return None


_length = _import_body._length  # the one Content-Length parser (board._login reads it here)


def activity_query(raw: str) -> dict:
    """/activity's `lines`, `src` and `follow` (decision 0081 r1), never refused: a `lines` not in
    LINES is DEFAULT_LINES, an unknown `src` is ignored and none left means every source, and
    `follow` is on only when it is exactly "1". The first `lines` and `follow` count."""
    from autohotfix.views import activity

    try:
        got = parse_qs(raw, keep_blank_values=True, max_num_fields=40)
    except ValueError:
        got = {}
    n = (got.get("lines") or [""])[0]
    lines = int(n) if n in {str(x) for x in activity.LINES} else activity.DEFAULT_LINES
    src = {s for s in got.get("src", []) if s in activity.SOURCES} or set(activity.SOURCES)
    return {"lines": lines, "src": src, "follow": (got.get("follow") or [""])[0] == "1"}


def _form(environ: dict) -> dict[str, str] | None:
    n = _length(environ)
    if n is None or n > MAX_BODY:
        return None
    raw = environ["wsgi.input"].read(n).decode("utf-8", "replace")
    return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}


def _same(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(a.encode(), b.encode())


class _Resp:
    def __init__(self, status: int, body: str | bytes, ctype: str = "text/html; charset=utf-8"):
        self.status, self.ctype = status, ctype
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.extra: list[tuple[str, str]] = []


def _redirect(to: str, *cookies: str) -> _Resp:
    r = _Resp(303, b"")
    r.extra = [("Location", to), *[("Set-Cookie", c) for c in cookies]]
    return r


# Served before the password check (0067): the stylesheet and the brand mark, which is also the
# tab icon (browsers ask for /favicon.ico whatever the page links).
STATIC = {
    "/static/board.css": ("board.css", "text/css; charset=utf-8"),
    "/static/mark.svg": ("mark.svg", "image/svg+xml"),
    "/favicon.ico": ("mark.svg", "image/svg+xml"),
}


def _static(path: str) -> _Resp:
    name, ctype = STATIC[path]
    body = resources.files("autohotfix.board").joinpath("static", name).read_bytes()
    return _Resp(200, body, ctype)


def _live_or_none(cfg_dir: Path) -> Config | None:
    """The live config, or None when no config version exists (0073 r11: not "cannot tell").
    A corrupt or unreadable config still raises load_live's own error (cannot tell): has_version
    is asked only after load_live failed, and a directory it cannot list is that error too."""
    # load_live first, has_version second: the app tests mock load_live over a missing dir
    try:
        return load_live(cfg_dir)[1]
    except ConfigError:
        try:
            missing = not has_version(cfg_dir)
        except OSError:
            missing = False
        if not missing:
            raise
        return None


def _read_and_route(ctx: BoardCtx, params: dict, session) -> _Resp:
    if bad := check_state(ctx.state, ctx.config_dir, read_only=True):
        raise CannotTell(_state_reason(bad))
    pattern = params.pop("_pattern")
    cfg = _live_or_none(ctx.config_dir)  # load_live before has_version: see _live_or_none
    if cfg is None and pattern not in _NO_CONFIG_PAGES:  # a fresh appliance (0073 r11)
        msg = ctx.sessions.take(session.token)
        body = '<p>Not set up yet: start at <a href="/setup">Setup</a>.</p>'
        return _Resp(200, html.page("Not set up yet", body, session.csrf, msg))
    store, msg = open_read_only(ctx.state), ctx.sessions.take(session.token)  # 0069 r4 one-shot
    try:
        props = read(store.open_proposals) if cfg is not None else []  # once (0070 r2)
        redact = _redact.build(cfg, ctx, props) if cfg is not None else _redact.paths_only(ctx)
        with html.redacting(redact):
            status, body = ROUTES[pattern](
                ctx,
                store,
                cfg,
                {
                    **params,
                    "csrf": session.csrf,
                    "message": msg,
                    "proposals": props,
                    "session_token": session.token,  # only /setup reads it (0074 r3)
                },
            )
    except BaseException:  # the page did not show it: kept for the next page
        _ = msg and ctx.sessions.say_if_empty(session.token, msg)
        raise
    finally:
        store.close()
    return _Resp(status, body)


def _post_import(ctx: BoardCtx, environ: dict, session) -> _Resp:
    """`POST /act/import`: 404 without the serve flags (body unread); the import lock taken
    without blocking (busy: 303 with `_act_import.BUSY`, body unread, 0073 r6); its own
    body reader (secrets in bytearrays), the CSRF check, the handler. The import runs inside
    the handler; the form is wiped on every exit, then the lock is released."""
    if ctx.importer is None:
        return _Resp(404, html.page("Not found", "<p>No such page.</p>", session.csrf))
    return _with_setup_lock(
        ctx, environ, session, "import",
        lambda e: _import_body.read(e),  # the import's fields and limit (0073 r4, r5)
        lambda c, s, f, now: importlib.import_module("autohotfix.board._act_import").handle(
            c, s, f, now
        ),
    )  # fmt: skip


def _post_rekey(ctx: BoardCtx, environ: dict, session) -> _Resp:
    """`POST /act/rekey` (launch review B3; 0073 as amended 2026-12-05): 404 without the serve
    flags (body unread); the setup lock shared with the import; the import's secret-form reader;
    CSRF; the handler, which runs the re-key inside the request."""
    if ctx.importer is None:
        return _Resp(404, html.page("Not found", "<p>No such page.</p>", session.csrf))
    return _with_setup_lock(
        ctx, environ, session, "rekey",
        lambda e: _import_body.read(e),
        lambda c, s, f, now: importlib.import_module("autohotfix.board._act_rekey").handle(
            c, s, f, now
        ),
    )  # fmt: skip


def _post_secret_or_job(ctx: BoardCtx, environ: dict, session, path: str) -> _Resp:
    """`POST /act/notify_set`, `/act/reboot_now` and `/act/revert` (launch review B8; 0069 as
    amended 2026-12-05): 404 without the serve flags (body unread), as the import: the secret is
    entered, and the keys are used, only where the credential forms are offered. Then the setup
    lock, the secret-form reader (`secret` in a bytearray), CSRF, the handler, the form wiped."""
    if ctx.importer is None:
        return _Resp(404, html.page("Not found", "<p>No such page.</p>", session.csrf))
    name = path[5:]
    if name == "notify_set":
        mod = importlib.import_module("autohotfix.board._act_notify")
        return _with_setup_lock(
            ctx, environ, session, name,
            lambda e: _import_body.read(e, ("secret",), mod.MAX_BODY),
            lambda c, s, f, now: mod.handle(c, s, f, now),
        )  # fmt: skip
    mod = importlib.import_module("autohotfix.board._act_hostrun")
    return _with_setup_lock(
        ctx, environ, session, name,
        lambda e: _import_body.read(e, (), mod.MAX_BODY),
        lambda c, s, f, now: mod.handle(c, s, name, f, now),
    )  # fmt: skip


_SECRET_OR_JOB = ("/act/notify_set", "/act/reboot_now", "/act/revert")


def _post_discover(ctx: BoardCtx, environ: dict, session) -> _Resp:
    """`POST /act/discover` (decision 0076 r1, r2, r6): 404 without the serve flags (body
    unread); no config-version check (discover precedes import); the setup lock shared with
    the import (busy: body unread); the form reader with no secret field and a 4096-byte
    limit; CSRF; the handler, which runs the scan inside the request."""
    if ctx.importer is None:
        return _Resp(404, html.page("Not found", "<p>No such page.</p>", session.csrf))
    return _with_setup_lock(
        ctx, environ, session, "discover",
        lambda e: _import_body.read(e, (), 4096),
        lambda c, s, f, now: importlib.import_module("autohotfix.board._act_discover").handle(
            c, s, f, now
        ),
    )  # fmt: skip


def _post_inventory(ctx: BoardCtx, environ: dict, session) -> _Resp:
    """`POST /act/inventory` (decision 0076 r1, r3, r6): 404 without the serve flags; no config
    version (or one that cannot be read): 303 /setup with a message; both before the body is
    read. Then the setup lock shared with the import (busy: body unread), the form reader with
    no secret field and the import's body limit (`IMPORT_MAX_BODY`), CSRF, the handler, which runs inside the request."""
    if ctx.importer is None:
        return _Resp(404, html.page("Not found", "<p>No such page.</p>", session.csrf))
    try:
        cfg = _live_or_none(ctx.config_dir)
    except Exception as e:  # noqa: BLE001  # value-free reason only (0068 r7)
        why = importlib.import_module("autohotfix.board._act")._why(e)
        return importlib.import_module("autohotfix.board._act_setup").say(
            ctx, session, f"cannot tell: {why}"
        )
    if cfg is None:
        ctx.sessions.say(session.token, NOT_SET_UP_ACTION)
        return _redirect("/setup")
    return _with_setup_lock(
        ctx, environ, session, "inventory",
        lambda e: _import_body.read(e, (), _import_body.IMPORT_MAX_BODY),
        lambda c, s, f, now: importlib.import_module("autohotfix.board._act_inventory").handle(
            c, s, f, now
        ),
    )  # fmt: skip


def _with_setup_lock(ctx: BoardCtx, environ: dict, session, what: str,
                     read_body: Callable, handle: Callable) -> _Resp:  # fmt: skip
    """The setup lock taken without blocking (busy: 303 with `_act_import.BUSY`, body unread,
    0073 r6, 0074 r8, 0076 r6); the secret-form body reader; the CSRF
    check; the handler. The form is wiped on every exit, then the lock is released."""
    if not ctx.import_busy.acquire(blocking=False):
        mod = importlib.import_module("autohotfix.board._act_import")
        ctx.sessions.say(session.token, mod.BUSY)
        sys.stderr.write(f"board: {what} busy\n")
        return _redirect(mod.BACK)
    try:
        form = read_body(environ)
        if isinstance(form, int):
            if form == 413:
                body = "<p>The request body is too large.</p>"
                return _Resp(413, html.page("Request too large", body, None))
            return _Resp(form, html.page("Bad request", "<p>bad request</p>", None))
        try:
            csrf = form.fields.get("csrf", [])
            if len(csrf) != 1 or not _same(csrf[0], session.csrf):
                body = "<p>Bad or missing CSRF token.</p>"
                return _Resp(403, html.page("Forbidden", body, None))
            return handle(ctx, session, form, ctx.clock())
        finally:
            form.wipe()
    finally:
        ctx.import_busy.release()


def _post_hv(ctx: BoardCtx, environ: dict, session, path: str) -> _Resp:
    """`POST /act/hv_cert` and `/act/hv_add` (decision 0074 r2, r8). In this order: 404 without
    the serve flags; no config version (or one that cannot be read): 303 /setup with a message;
    both before the body is read. Then `hv_cert`: the shared parser, CSRF, the non-blocking
    cert lock, the handler. `hv_add` (0074 r4, r8): the setup lock shared with the import
    (busy: body unread), the secret-form reader with `secret` in a bytearray and the
    `HV_MAX_BODY` limit, CSRF, the handler, the form wiped, the lock released."""
    nf = _Resp(404, html.page("Not found", "<p>No such page.</p>", session.csrf))
    if ctx.importer is None:
        return nf
    mod = importlib.import_module("autohotfix.board._act_hv")
    try:
        cfg = _live_or_none(ctx.config_dir)
    except Exception as e:  # noqa: BLE001  # value-free reason only (0068 r7)
        why = importlib.import_module("autohotfix.board._act")._why(e)
        ctx.sessions.say(session.token, mod.free(ctx, f"cannot tell: {why}"))
        return _redirect(mod.BACK)
    if cfg is None:
        ctx.sessions.say(session.token, NOT_SET_UP_ACTION)
        return _redirect(mod.BACK)
    if path == "/act/hv_add":
        return _with_setup_lock(
            ctx, environ, session, "hv_add",
            lambda e: _import_body.read(e, ("secret",), mod.HV_MAX_BODY),
            lambda c, s, f, now: mod.handle_add(c, s, f, now),
        )  # fmt: skip
    if path != "/act/hv_cert":
        return nf
    form = _form(environ)
    if form is None:
        return _Resp(*_bad_form(environ))
    if not _same(form.get("csrf"), session.csrf):
        return _Resp(403, html.page("Forbidden", "<p>Bad or missing CSRF token.</p>", None))
    if not ctx.cert_busy.acquire(blocking=False):
        ctx.sessions.say(session.token, mod.CERT_BUSY)
        return _redirect(mod.BACK)
    try:
        return mod.handle_cert(ctx, session, form)
    finally:
        ctx.cert_busy.release()


_CLAIM_LOCKED = ("Too many attempts", "<p>Try again in a minute.</p>")
WRONG_CLAIM = "Wrong or used claim code."


def _claim_stored(ctx: BoardCtx) -> tuple[str | None, _Resp | None]:
    """The stored claim hash, or the 503 page that replaces the form: no code yet is "not
    ready"; a file the 0044 rules reject, or a malformed hash, is cannot tell (0078 r1)."""
    try:
        stored = claim.read_claim(ctx.secrets_dir)
    except SecretProblem as e:
        return None, _Resp(503, html.cannot_tell(_reason(e)))
    if stored is None:
        return None, _Resp(503, html.claim_not_ready_page())
    if not valid_hash(stored):
        return None, _Resp(503, html.cannot_tell("the board claim file is malformed"))
    return stored, None


def _claim_page(ctx: BoardCtx, error: str = "") -> _Resp:
    token = ctx.sessions.login_token()
    r = _Resp(200, html.claim_page(token, error))
    r.extra = [("Set-Cookie", f"{LOGIN_COOKIE}={token}; {COOKIE_FLAGS}")]
    return r


def _unclaimed(ctx: BoardCtx, environ: dict, scheme: str) -> _Resp:
    """A FRONT request while no password exists (0078 r1): every GET is the claim page; the
    only POST is `/claim`, under the front's Origin rule."""
    _, refusal = _claim_stored(ctx)
    if refusal is not None:
        return refusal
    method, path = environ.get("REQUEST_METHOD", "GET"), environ.get("PATH_INFO", "")
    if method == "GET":
        return _claim_page(ctx)
    if method != "POST":
        return _Resp(405, html.page("Method not allowed", "<p>No such action.</p>", None))
    if not _origin_ok(environ, scheme):
        return _Resp(403, html.page("Forbidden", "<p>Foreign origin.</p>", None))
    if path != "/claim":
        return _Resp(404, html.page("Not found", "<p>No such page.</p>", None))
    form = _form(environ)
    if form is None:
        return _Resp(*_bad_form(environ))
    client = client_of(environ)  # a front request: the per-client claim window (r9 I2)
    if ctx.sessions.locked("claim", client):  # before scrypt and before the token is spent
        return _Resp(429, html.page(*_CLAIM_LOCKED, None))
    if not _HASH_SLOTS.acquire(blocking=False):
        return _Resp(429, html.page("Busy", "<p>Try again shortly.</p>", None))
    try:
        return _check_claim(ctx, environ, form, client)
    finally:
        _HASH_SLOTS.release()


def _check_claim(ctx: BoardCtx, environ: dict, form: dict[str, str], client: str | None) -> _Resp:
    token = form.get("token")
    bad = _Resp(403, html.page("Forbidden", "<p>Bad or missing claim token.</p>", None))
    if not _same(token, _cookies(environ).get(LOGIN_COOKIE)):
        return bad
    state = ctx.sessions.token_state(token)
    if state == "expired":  # this process's own token, with its own cookie: a fresh form
        return _claim_page(ctx, EXPIRED_TEXT)
    if state != "ok":
        return bad
    pw = form.get("password", "")
    if pw != form.get("password2", ""):  # spends nothing: no scrypt follows (0067 r5)
        return _claim_page(ctx, "The two passwords differ.")
    if len(pw) < MIN_LEN:
        return _claim_page(ctx, f"The password must be at least {MIN_LEN} characters.")
    if not ctx.sessions.spend_login_token(token):  # one use, just before the claim lock: a
        # refusal inside it (claimed, replaced code, locked) leaves the token spent (0067 r5)
        return bad
    with claim.LOCK:  # check, write and remove as one step: a code works once
        if read_password(ctx.secrets_dir) is not None:
            return _Resp(404, html.page("Not found", "<p>No such page.</p>", None))
        stored, refusal = _claim_stored(ctx)  # read again: a reset may have replaced it
        if refusal is not None:
            return refusal
        if ctx.sessions.locked("claim", client):
            return _Resp(429, html.page(*_CLAIM_LOCKED, None))
        if not claim.check_claim(form.get("code", ""), stored):
            ctx.sessions.login(False, "claim", client=client)  # claim channel, this client only
            if ctx.sessions.locked("claim", client):
                return _Resp(429, html.page(*_CLAIM_LOCKED, None))
            return _claim_page(ctx, WRONG_CLAIM)
        if not claim.consume(ctx.secrets_dir, pw):
            sys.stderr.write(
                "board: claimed; the directory sync failed, so it may not survive a power cut\n"
            )
        else:
            sys.stderr.write("board: claimed on the front\n")
    try:  # the stamp of the line consume just wrote, read back (never the plaintext)
        written = read_password(ctx.secrets_dir)
    except SecretProblem:
        written = None
    session = ctx.sessions.login(
        True, "claim", password_stamp(written) if written else "", client=client
    )
    clear = f"{LOGIN_COOKIE}=; Max-Age=0; {COOKIE_FLAGS}"
    if session is None:  # cannot happen after the checks above; the password is set either way
        return _redirect("/login", clear)
    return _redirect("/setup", f"{SESSION_COOKIE}={session}; {COOKIE_FLAGS}", clear)  # 0078 r1


def _handle(ctx: BoardCtx, environ: dict) -> _Resp:
    front = environ.get(FRONT_KEY) is True  # only the board's own socket handler sets it (0077 r3)
    if front:  # 0077 r4: the certificate's names, and `https`
        try:
            names = ctx.front_names() if callable(ctx.front_names) else ctx.front_names
        except CertProblem:
            return _Resp(503, html.cannot_tell("the front certificate cannot be read"))
        host_ok, scheme = front_host_ok(environ.get("HTTP_HOST"), names), "https"
    else:  # the tunnel: as before (0067 r5 r7)
        host_ok, scheme = _host_ok(environ), environ.get("wsgi.url_scheme", "http")
    if not host_ok:
        return _Resp(421, html.page("Misdirected request", "<p>Unknown host name.</p>", None))
    if ctx.importer is not None and not front and not ctx.importer.tunnel_ok:
        ctx = replace(ctx, importer=None)  # 0077 r5: no credential form on this tunnel request
    method, path = environ.get("REQUEST_METHOD", "GET"), environ.get("PATH_INFO", "")
    if path in STATIC and method == "GET":  # before the password check: 0067
        return _static(path)
    try:
        stored = read_password(ctx.secrets_dir)
    except SecretProblem as e:  # 0044 rejected file: cannot tell, never the set-password page
        return _Resp(503, html.cannot_tell(_reason(e)))
    if stored is None:  # the claim on the front, the console pointer on the tunnel (0078 r1)
        return _unclaimed(ctx, environ, scheme) if front else _Resp(503, html.set_password_page())
    if not valid_hash(stored):  # 0021: a corrupt hash is cannot-tell, not a login form
        return _Resp(503, html.cannot_tell("the board password file is malformed"))
    if path == "/claim" and method == "POST":  # a password exists: there is nothing to claim
        return _Resp(404, html.page("Not found", "<p>No such page.</p>", None))
    if method == "POST" and not _origin_ok(environ, scheme):
        return _Resp(403, html.page("Forbidden", "<p>Foreign origin.</p>", None))
    if path == "/login" and method == "GET":
        return _login_page(ctx)
    if path == "/login" and method == "POST":
        return _post_login(ctx, environ, stored)
    session = ctx.sessions.get(_cookies(environ).get(SESSION_COOKIE), password_stamp(stored))
    if session is None:
        return _redirect("/login")
    if method == "POST" and path in ("/act/hv_cert", "/act/hv_add"):  # before the shared parser
        return _post_hv(ctx, environ, session, path)
    if method == "POST" and path == "/act/import":  # before the shared parser (0073 r5)
        return _post_import(ctx, environ, session)
    if method == "POST" and path == "/act/rekey":  # before the shared parser (B3)
        return _post_rekey(ctx, environ, session)
    if method == "POST" and path in _SECRET_OR_JOB:  # before the shared parser (B8)
        return _post_secret_or_job(ctx, environ, session, path)
    if method == "POST" and path == "/act/discover":  # before the shared parser (0076 r2)
        return _post_discover(ctx, environ, session)
    if method == "POST" and path == "/act/inventory":  # before the shared parser (0076 r3)
        return _post_inventory(ctx, environ, session)
    if method == "POST":
        form = _form(environ)
        if form is None:
            return _Resp(*_bad_form(environ))
        if not _same(form.get("csrf"), session.csrf):
            return _Resp(403, html.page("Forbidden", "<p>Bad or missing CSRF token.</p>", None))
        if path == "/logout":
            ctx.sessions.logout(session.token)
            return _redirect("/login", f"{SESSION_COOKIE}=; Max-Age=0; {COOKIE_FLAGS}")
        if path.startswith("/act/"):  # 0069: after the session and CSRF checks
            return importlib.import_module("autohotfix.board._act").handle(
                ctx, session, path[5:], form, ctx.clock()
            )
        return _Resp(405, html.page("Method not allowed", "<p>No such action.</p>", None))
    params = _match(path) if method == "GET" else None
    if params is None:
        return _Resp(404, html.page("Not found", "<p>No such page.</p>", session.csrf))
    params["query"] = environ.get("QUERY_STRING", "")
    if params["_pattern"] == "/activity":
        params |= activity_query(params["query"])
    return _read_and_route(ctx, params, session)


def _respond(ctx: BoardCtx, environ: dict) -> _Resp:
    try:
        return _handle(ctx, environ)
    except CannotTell as e:
        return _Resp(503, html.cannot_tell(str(e)))
    except READ_ERRORS as e:
        return _Resp(503, html.cannot_tell(_reason(e)))
    except Exception as e:  # noqa: BLE001  # no traceback, no message: the type only (0044)
        sys.stderr.write(f"board: internal error {type(e).__name__}\n")
        return _Resp(500, html.page("Internal error", "<p>internal error</p>", None))


def _appliance_notice(path: Path | None) -> str:
    """The strip for the last OS patch (0078 r8): "" unless it failed or a reboot is needed.
    Read per request (a tiny file); anything unreadable or malformed shows nothing."""
    if path is None:
        return ""
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return ""
    if not isinstance(doc, dict):
        return ""
    lines = []
    if doc.get("outcome") == "failed":
        at, why = doc.get("at"), doc.get("reason")
        if isinstance(at, str) and isinstance(why, str):
            line = f"Appliance OS update failed {at}: {why}"
            la = doc.get("last_attempt")
            if (
                isinstance(la, dict)
                and isinstance(la.get("at"), str)
                and isinstance(la.get("reason"), str)
            ):
                line += f" (a later attempt did not run {la['at']}: {la['reason']})"
            lines.append(line)
    if doc.get("reboot_needed") is True:
        lines.append(
            "Appliance needs a reboot for a kernel update (use [P] on the console, then start the VM)."
        )
    return "".join(f'<p class="notice" role="alert">{html.esc(t)}</p>' for t in lines)


def make_app(ctx: BoardCtx) -> Callable:
    def app(environ, start_response):
        with html.redacting(_redact.paths_only(ctx)):  # also the cannot-tell and 500 pages
            resp = _respond(ctx, environ)
            if ctx.appliance_status is not None and resp.ctype.startswith("text/html"):
                strip = _appliance_notice(ctx.appliance_status)  # redacted like the page (0068 r7)
                body = resp.body.decode("utf-8", "replace")
                if strip and "<main>" in body:
                    resp.body = body.replace("<main>", "<main>" + strip, 1).encode("utf-8")
        headers = [("Content-Type", resp.ctype), ("Content-Length", str(len(resp.body)))]
        start_response(
            f"{resp.status} {_REASONS.get(resp.status, 'Error')}", headers + HEADERS + resp.extra
        )
        return [resp.body]

    return app
