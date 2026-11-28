# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host-name and Origin checks for the board (decision 0067 r7)."""

from __future__ import annotations

import hmac
import re

_HOST_RE = re.compile(r"\A(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?\Z")


def _host_ok(environ: dict) -> bool:
    """0067 r7: only loopback Host names, or a DNS-rebinding page passes the Origin check."""
    return bool(_HOST_RE.match(environ.get("HTTP_HOST", "")))


def _origin_ok(environ: dict) -> bool:
    origin = environ.get("HTTP_ORIGIN")
    if origin is None:
        return True
    own = f"{environ.get('wsgi.url_scheme', 'http')}://{environ['HTTP_HOST']}"
    return hmac.compare_digest(origin.encode("utf-8", "replace"), own.encode())
