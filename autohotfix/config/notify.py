# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Builders for `global.notify`: typed alert channels (decision 0062 r1-r6, config side).

Holds no secret: `auth: true` or an email `user` only says a `notify-<name>.secret` file is
needed at send time (0044, 0062 r5). Imports `_validate` as a module, like `_hypervisors`.
Channel names are unique ignoring case: two names that differ only in case would share one
secret file name. `auth` and `tls_fingerprint` each need an https url. An ntfy `url` is the
server's base URL: the message is JSON-published by a POST to the url's path (`/` when it has
none) with the topic in the body, so a url with a path is posted to that path.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from autohotfix._ids import HOST_ID_RE
from autohotfix.config import _hypervisors as _hv
from autohotfix.config import _validate as v
from autohotfix.config.model import Channel, Email, Ntfy, Webhook

KINDS = ("ntfy", "webhook", "email")
_TOPIC_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")
_ADDR_RE = re.compile(r"\A[^@\s]+@[^@\s]+\Z")
_DEFAULT_PORT = {"starttls": 587, "tls": 465, "none": 25}


def _channel_url(value: str, path: str) -> str:
    """http(s)://host[:port][/path]: no query, fragment or userinfo (0062 r2)."""
    v._url(value, path)
    u = urlsplit(value)
    try:
        u.port  # noqa: B018 - raises ValueError for a non-numeric or out-of-range port
        ok = not ("?" in value or "#" in value or "@" in u.netloc or "\\" in value)
    except ValueError:
        ok = False
    if not ok:
        raise v.Failure(
            path,
            "expected http(s)://host[:port][/path] with no query, fragment or userinfo, "
            f"got {value!r}",
        )
    return value


def _http_common(n: dict, path: str) -> tuple[str, bool, bytes | None]:
    url = _channel_url(v._str(n, "url", path), f"{path}.url")
    auth = v._bool(n, "auth", path, False)
    if auth and urlsplit(url).scheme == "http":
        raise v.Failure(f"{path}.auth", "auth needs an https url: a secret is never sent over http")
    fp = None
    if "tls_fingerprint" in n:
        if urlsplit(url).scheme != "https":
            raise v.Failure(f"{path}.tls_fingerprint", "a pin needs an https url")
        fp = _hv._fingerprint(v._str(n, "tls_fingerprint", path), f"{path}.tls_fingerprint")
    return url, auth, fp


def _email_to(n: dict, path: str) -> tuple[str, ...]:
    items = v._list(n.get("to"), f"{path}.to") if "to" in n else []
    if not 1 <= len(items) <= 10:
        raise v.Failure(f"{path}.to", f"expected 1-10 addresses, got {len(items)}")
    out = []
    for i, a in enumerate(items):
        p = f"{path}.to[{i}]"
        if not isinstance(a, str) or not _ADDR_RE.fullmatch(a) or v._CTRL_RE.search(a):
            raise v.Failure(p, "expected an address like name@host")
        out.append(a)
    return tuple(out)


def _email(n: dict, name: str, path: str) -> Email:
    tls = v._enum(n, "tls", path, ("starttls", "tls", "none"), "starttls")
    host = v._addr(v._str(n, "smtp_host", path), f"{path}.smtp_host")
    port = v._int(n, "port", path, _DEFAULT_PORT[tls], lo=1, hi=65535)
    user = v._opt_str(n, "user", path)
    if user is not None and v._CTRL_RE.search(user):
        raise v.Failure(f"{path}.user", "must not contain control characters")
    if user is not None and tls == "none":
        raise v.Failure(
            f"{path}.tls", "tls 'none' is not allowed with a user: the password would go in clear"
        )
    sender = v._str(n, "from", path)
    if not _ADDR_RE.fullmatch(sender) or v._CTRL_RE.search(sender):
        raise v.Failure(f"{path}.from", "expected an address like name@host")
    return Email(name, host, port, tls, user, sender, _email_to(n, path))  # type: ignore[arg-type]


def _channel(node: Any, path: str) -> Channel:
    v._obj(node, path, ("name", "kind"), tuple(KINDS_FIELDS))
    kind = v._enum(node, "kind", path, KINDS)
    required, optional = _FIELDS[kind]
    n = v._obj(node, path, ("name", "kind", *required), optional)
    name = v._str(n, "name", path)
    if not HOST_ID_RE.fullmatch(name):
        raise v.Failure(f"{path}.name", f"expected [A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}, got {name!r}")
    if kind == "email":
        return _email(n, name, path)
    url, auth, fp = _http_common(n, path)
    if kind == "webhook":
        return Webhook(name, url, auth, fp)
    topic = v._str(n, "topic", path)
    if not _TOPIC_RE.fullmatch(topic):
        raise v.Failure(f"{path}.topic", f"expected [A-Za-z0-9_-]{{1,64}}, got {topic!r}")
    return Ntfy(name, url, topic, auth, fp)


_FIELDS = {
    "ntfy": (("url", "topic"), ("auth", "tls_fingerprint")),
    "webhook": (("url",), ("auth", "tls_fingerprint")),
    "email": (("smtp_host", "from", "to"), ("port", "tls", "user")),
}
KINDS_FIELDS = tuple(sorted({k for req, opt in _FIELDS.values() for k in (*req, *opt)}))


def parse_channels(node: Any, path: str) -> tuple[Channel, ...]:
    """`node` is the list under `global.notify`; `path` names it (e.g. `$.global.notify`)."""
    items = v._list(node, path)
    chans = tuple(_channel(item, f"{path}[{i}]") for i, item in enumerate(items))
    v._unique([(f"{path}[{i}].name", c.name.lower()) for i, c in enumerate(chans)], "channel name")
    return chans


def secret_needed(ch: Channel) -> bool:
    """True when a `<secrets_dir>/notify-<name>.secret` file must exist (0062 r5)."""
    if isinstance(ch, Email):
        return ch.user is not None
    return ch.auth
