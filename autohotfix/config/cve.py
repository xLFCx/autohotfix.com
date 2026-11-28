# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Builder for `global.cve`: the vulnerability lane's switch and OSV endpoint (decision 0064 r2).

`osv_url` is the base URL of an OSV API: `https://host[:port][/path]`, https only, no query,
fragment, userinfo or trailing slash. The URL rule is the notify channel rule plus https and
no trailing slash. Holds no secret (0044).
"""

from __future__ import annotations

from typing import Any

from autohotfix.config import _validate as v
from autohotfix.config.model import Cve
from autohotfix.config.notify import _channel_url

DEFAULT_OSV_URL = "https://api.osv.dev"


def _osv_url(value: str, path: str) -> str:
    _channel_url(value, path)
    if not value.startswith("https://") or value.endswith("/"):
        raise v.Failure(
            path, f"expected https://host[:port][/path] with no trailing slash, got {value!r}"
        )
    return value


def parse_cve(node: Any, path: str) -> Cve:
    """`node` is the object under `global.cve` (None when absent); `path` names it."""
    n = v._obj({} if node is None else node, path, (), ("enabled", "osv_url"))
    url = v._str(n, "osv_url", path) if "osv_url" in n else DEFAULT_OSV_URL
    return Cve(v._bool(n, "enabled", path, True), _osv_url(url, f"{path}.osv_url"))
