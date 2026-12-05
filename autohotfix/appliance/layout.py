# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Where everything lives on the appliance image (decision 0078 r8). `under(root)` re-roots it."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

APP = Path("/opt/autohotfix")
DATA = Path("/var/lib/autohotfix")
STATE = DATA / "state.db"
CONFIG = DATA / "config"
KEYS = DATA / "keys"
SECRETS = DATA / "secrets"
KNOWN_HOSTS = DATA / "known_hosts"
STATUS_DIR = DATA / "appliance"
MARKER = DATA / ".autohotfix-data"
ENGINE_LOCK = DATA / "appliance/engine.lock"
RUN = Path("/run/autohotfix")
FRONT_SOCKET = RUN / "board.sock"
CONSOLE_RUN = Path("/run/autohotfix-console")
RUN_LOCK = Path("/run/autohotfix-readdress.lock")
NGINX_RUN = Path("/run/nginx")  # nginx.conf's pid dir; its service makes it, `nginx -t` needs it

_NAMES = [
    "APP",
    "DATA",
    "STATE",
    "CONFIG",
    "KEYS",
    "SECRETS",
    "KNOWN_HOSTS",
    "STATUS_DIR",
    "MARKER",
    "ENGINE_LOCK",
    "RUN",
    "FRONT_SOCKET",
    "CONSOLE_RUN",
    "RUN_LOCK",
    "NGINX_RUN",
]


def under(root: Path) -> SimpleNamespace:
    """The same tree rooted at `root` (tests and the lab)."""
    root = Path(root)
    return SimpleNamespace(**{n: root / globals()[n].relative_to("/") for n in _NAMES})
