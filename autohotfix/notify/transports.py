# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One send on an alert channel: ntfy, webhook or email (decision 0062 r2-r6).

- The secret (`<secrets_dir>/notify-<name>.secret`, 0044 / 0050 r4) is read at send time, put
  only into the Authorization header or the SMTP login, and dropped before anything is raised.
- HTTP is one `http.client` request: a redirect is never followed (a 3xx is `http 3xx`). https
  verifies CA and host name with `ssl.create_default_context()`, or with `tls_fingerprint` the
  0050 r5 pin (`PinnedHttps`), checked before any request byte. Auth or a pin over http fails.
- SMTP: `SMTP_SSL`, or `SMTP` plus `starttls` (never a plain fallback), both verified. Some
  recipients refused and the rest accepted is `PartlySent` (launch review r7).
- A failure is `SendFailed(why)`: a status code, an exception TYPE or a fixed text, never a
  response body, a header or the secret. It is raised outside every `except` block, so no
  `__cause__` / `__context__` carries the original exception.

`http.client`, `smtplib`, `ssl` and `PinnedHttps` are looked up as module attributes when
`send` runs (never bound at import or as defaults), so a patched module is what runs.
"""

from __future__ import annotations

import email.errors
import email.message
import email.utils
import hashlib
import http.client
import json
import smtplib
import ssl
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from autohotfix import _secret
from autohotfix._ids import HOST_ID_RE
from autohotfix.config.model import Channel, Email, Ntfy, Webhook
from autohotfix.config.notify import secret_needed
from autohotfix.hypervisor import https as _https
from autohotfix.hypervisor.base import HvFailed
from autohotfix.notify.deliver import Send

HTTP_TIMEOUT_S = 10.0
SMTP_TIMEOUT_S = 20.0
_PRIORITY = {"urgent": 5, "high": 4, "default": 3, "low": 2}  # ntfy's 1-5 scale
_TAGS = {"alert": ("warning",), "recovered": ("white_check_mark",)}
_PIN_MISMATCH = "certificate does not match the pinned fingerprint"


class SendFailed(Exception):
    """A send that was not accepted. `why` never holds a body, a header value or a secret."""

    def __init__(self, why: str) -> None:
        self.why = why
        super().__init__(why)

    def __str__(self) -> str:
        return self.why

    def __repr__(self) -> str:
        return f"SendFailed({self.why!r})"


class PartlySent(SendFailed):
    """SMTP took the message for some recipients and refused the others (launch review r7).
    Not accepted (0062 r6: every recipient), but delivered: the caller records who got it, so
    the alert is not sent to them again every pass. `delivered` and `refused` are addresses from
    the channel's config, never a server reply."""

    def __init__(self, why: str, delivered: tuple[str, ...], refused: tuple[str, ...]) -> None:
        super().__init__(why)
        self.delivered = delivered
        self.refused = refused

    def __repr__(self) -> str:
        return f"PartlySent({self.why!r}, {self.delivered!r}, {self.refused!r})"


def notify_secret_path(secrets_dir: Path, ch: Channel) -> Path:
    if not HOST_ID_RE.fullmatch(ch.name):
        raise SendFailed("channel name is not usable for a secret file name")
    return Path(secrets_dir) / f"notify-{ch.name}.secret"


def _read_secret(ch: Channel, secrets_dir: Path | None) -> str | None:
    if not secret_needed(ch):
        return None
    if secrets_dir is None:
        raise SendFailed(f"needs notify-{ch.name}.secret but no secrets directory was given")
    path = notify_secret_path(secrets_dir, ch)
    try:
        return _secret.read_secret_file(path)
    except _secret.SecretProblem as e:
        why = e.reason  # names the path and the rule, never the contents
    raise SendFailed(why)


def _what(e: BaseException) -> str:
    return "timed out" if isinstance(e, TimeoutError) else type(e).__name__


def http_request(ch: Ntfy | Webhook, send: Send, at: str) -> tuple[str, bytes, dict]:
    """(path, JSON body, headers) for one POST. Pure; never an Authorization header."""
    if isinstance(ch, Ntfy):
        doc: dict = {
            "topic": ch.topic,
            "title": send.title,
            "message": send.body,
            "priority": _PRIORITY.get(send.priority, 3),
            "tags": list(_TAGS.get(send.event, ())),
        }
    else:
        doc = {
            "key": send.key,
            "event": send.event,
            "title": send.title,
            "body": send.body,
            "since": send.since,
            "at": at,
        }
    body = json.dumps(doc, sort_keys=True).encode("ascii")
    headers = {"Content-Type": "application/json", "User-Agent": "autohotfix"}
    return urlsplit(ch.url).path or "/", body, headers


def _post(ch: Ntfy | Webhook, host: str, port: int, req: tuple[str, bytes, dict]) -> int | str:
    """The HTTP status, or a why. Never raises."""
    path, body, headers = req
    kind = "ntfy" if isinstance(ch, Ntfy) else "webhook"
    if ch.tls_fingerprint is not None:
        pinned = _https.PinnedHttps(host, port, ch.tls_fingerprint, HTTP_TIMEOUT_S, kind=kind)
        try:
            return pinned.request("POST", path, headers, body)[0]
        except _https.CertMismatch:
            return _PIN_MISMATCH
        except HvFailed as e:  # built from type names only (0050)
            return str(e).removeprefix(f"{kind} ")
        except Exception as e:  # noqa: BLE001 - only the type name leaves
            return f"connection failed ({_what(e)})"
    conn = None
    try:
        if urlsplit(ch.url).scheme == "https":
            conn = http.client.HTTPSConnection(
                host, port, timeout=HTTP_TIMEOUT_S, context=ssl.create_default_context()
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=HTTP_TIMEOUT_S)
        conn.request("POST", path, body=body, headers=headers)
        return conn.getresponse().status  # the body is never read
    except Exception as e:  # noqa: BLE001 - only the type name leaves
        what = _what(e)
    finally:
        if conn is not None:
            conn.close()
    return f"connection failed ({what})"


def _send_http(ch: Ntfy | Webhook, send: Send, secrets_dir: Path | None, at: str) -> None:
    u = urlsplit(ch.url)
    if u.scheme != "https" and (ch.auth or ch.tls_fingerprint is not None):
        raise SendFailed("auth and tls_fingerprint need an https url")
    try:
        host, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        host, port = "", 0
    if not host:
        raise SendFailed("url has no usable host or port")
    secret = _read_secret(ch, secrets_dir)
    req = http_request(ch, send, at)
    if secret is not None:
        req[2]["Authorization"] = f"Bearer {secret}"
    secret = None
    try:
        result = _post(ch, host, port, req)
    finally:
        req[2].clear()  # no frame left behind holds the header
    if isinstance(result, str):
        raise SendFailed(result)
    if not 200 <= result < 300:
        raise SendFailed(f"http {int(result)}")


def _message(ch: Email, send: Send, at: str) -> email.message.EmailMessage | str:
    try:
        msg = email.message.EmailMessage()
        msg["Subject"] = send.title
        msg["From"] = ch.from_
        msg["To"] = ", ".join(ch.to)
        msg["Date"] = email.utils.format_datetime(datetime.fromisoformat(at))
        seed = f"{ch.name}\0{send.key}\0{send.event}\0{at}".encode()
        domain = ch.from_.rsplit("@", 1)[1]
        msg["Message-ID"] = f"<{hashlib.sha256(seed).hexdigest()[:32]}@{domain}>"
        if send.priority == "urgent":  # the subject stays the title; only urgent gets a header
            msg["Importance"] = "high"
        msg.set_content(f"{send.body}\n\nkey: {send.key}\nsince: {send.since}\n")
    except (ValueError, TypeError, IndexError, email.errors.MessageError) as e:
        return f"message could not be built ({_what(e)})"
    return msg


def _split_refused(to: tuple[str, ...], refused: dict) -> tuple[tuple, tuple] | None:
    """(delivered, refused) config entries, or None when that cannot be told (G1 fix round 1:
    fail closed). smtplib's refused keys come from parsing the To header, so every config
    entry must parse to exactly one address, and each refused key must be the address of
    exactly one entry; an entry like `a,ok@x.com` is two recipients and is never guessed."""
    one: list[str] = []
    for entry in to:
        got = email.utils.getaddresses([entry])
        if len(got) != 1 or not got[0][1]:
            return None
        one.append(got[0][1])
    gone: set[int] = set()
    for key in refused:
        hits = [i for i, a in enumerate(one) if a == key]
        if len(hits) != 1:
            return None
        gone.add(hits[0])
    return (
        tuple(e for i, e in enumerate(to) if i not in gone),
        tuple(e for i, e in enumerate(to) if i in gone),
    )


def _send_email(ch: Email, send: Send, secrets_dir: Path | None, at: str) -> None:
    if ch.user is not None and ch.tls == "none":
        raise SendFailed("a user needs tls 'starttls' or 'tls'")
    msg = _message(ch, send, at)
    if isinstance(msg, str):
        raise SendFailed(msg)
    secret = _read_secret(ch, secrets_dir)
    smtp = None
    why = ""
    partly: tuple[tuple[str, ...], tuple[str, ...]] | None = None
    try:
        ctx = ssl.create_default_context()
        # EHLO names the sender's domain: no getfqdn() reverse lookup, no local host name sent.
        kw = {"timeout": SMTP_TIMEOUT_S, "local_hostname": ch.from_.rsplit("@", 1)[1]}
        if ch.tls == "tls":
            smtp = smtplib.SMTP_SSL(ch.smtp_host, ch.port, context=ctx, **kw)
        else:
            smtp = smtplib.SMTP(ch.smtp_host, ch.port, **kw)
        if ch.tls == "starttls":
            smtp.starttls(context=ctx)  # no STARTTLS offered: SMTPNotSupportedError, no fallback
        if ch.user is not None:
            smtp.login(ch.user, secret or "")
        secret = None
        refused = smtp.send_message(msg)
        if refused:  # the rest were accepted (all refused raises SMTPRecipientsRefused)
            why = f"recipients refused: {len(refused)}"
            partly = _split_refused(ch.to, refused)
        try:
            smtp.quit()
        except Exception:  # noqa: BLE001, S110 - the message was already accepted or refused
            pass
    except smtplib.SMTPRecipientsRefused as e:
        why = f"recipients refused: {len(e.recipients)}"
    except smtplib.SMTPAuthenticationError as e:
        why = f"smtp authentication failed ({int(e.smtp_code)})"
    except smtplib.SMTPResponseException as e:
        why = f"smtp {int(e.smtp_code)}"
    except Exception as e:  # noqa: BLE001 - only the type name leaves
        why = f"connection failed ({_what(e)})"
    finally:
        secret = None
        if smtp is not None:
            smtp.close()
        smtp = None  # smtplib keeps the password on the object
    if why and partly is not None and partly[0]:
        raise PartlySent(why, *partly)
    if why:
        raise SendFailed(why)


def send(ch: Channel, send: Send, secrets_dir: Path | None, at: str) -> None:
    """Deliver `send` on `ch`; returns when accepted (HTTP 2xx, every recipient), else
    SendFailed (`PartlySent` when some SMTP recipients got it)."""
    if isinstance(ch, Email):
        _send_email(ch, send, secrets_dir, at)
    elif isinstance(ch, Ntfy | Webhook):
        _send_http(ch, send, secrets_dir, at)
    else:
        raise SendFailed(f"unknown channel type {type(ch).__name__}")
