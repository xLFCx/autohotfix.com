# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Where everything lives on the appliance image (decision 0078 r4, r8; r4 amended 2026-12-05).
`under(root)` re-roots it.

The board (user `autohotfix`) is LAN-facing, so DATA itself is ROOT's (`root:autohotfix` 0750):
the board can create, rename or remove nothing at DATA's top level. Everything it writes lives in
a board-owned subdirectory (BOARD_DIRS); what root writes and the board only reads (the TLS pair,
the patch status, the readdress stamp) lives in root-owned subdirectories (ROOT_DIRS).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

APP = Path("/opt/autohotfix")
DATA = Path("/var/lib/autohotfix")
STATE_DIR = DATA / "state"
STATE = STATE_DIR / "state.db"
CONFIG = DATA / "config"
KEYS = DATA / "keys"
SECRETS = DATA / "secrets"
SSH_DIR = DATA / "ssh"
KNOWN_HOSTS = SSH_DIR / "known_hosts"
STATUS_DIR = DATA / "appliance"  # the board's job-*.json, running-*.json and the engine lock
ENGINE_LOCK = STATUS_DIR / "engine.lock"
JOB_LOG_DIR = STATUS_DIR / "log"  # the board jobs' <job>.log (+ one .1), decision 0081 r1
RUN_PROGRESS = STATUS_DIR / "progress-run.json"  # the engine pass's host and lane (0081 r1)
TLS_DIR = DATA / "tls"  # root's: board-tls.key (root 0600), board-tls.crt (root:autohotfix 0640)
ROOT_STATUS = DATA / "appliance-root"  # root's, root:autohotfix 0640: patch.*, readdress.json
PATCH_STATUS = ROOT_STATUS / "patch.json"
PATCH_LOG = ROOT_STATUS / "patch.log"  # root:autohotfix 0640, like patch.json (0081 r1)
MARKER = DATA / ".autohotfix-data"
RUN = Path("/run/autohotfix")
FRONT_SOCKET = RUN / "board.sock"
CONSOLE_RUN = Path("/run/autohotfix-console")
RUN_LOCK = Path("/run/autohotfix-readdress.lock")
NGINX_RUN = Path("/run/nginx")  # nginx.conf's pid dir; its service makes it, `nginx -t` needs it

DATA_MODE = 0o750  # root:autohotfix
# (name under DATA, mode): owned autohotfix:autohotfix, the board writes in them
BOARD_DIRS = (
    ("state", 0o700),
    ("config", 0o700),
    ("keys", 0o700),
    ("secrets", 0o700),
    ("ssh", 0o700),
    ("appliance", 0o750),
)
# (name under DATA, mode): owned root:autohotfix, the board only reads in them
ROOT_DIRS = (("tls", 0o750), ("appliance-root", 0o750))
ROOT_FILE_MODE = 0o640  # root:autohotfix files in ROOT_DIRS the board reads

_NAMES = [
    "APP",
    "DATA",
    "STATE_DIR",
    "STATE",
    "CONFIG",
    "KEYS",
    "SECRETS",
    "SSH_DIR",
    "KNOWN_HOSTS",
    "STATUS_DIR",
    "ENGINE_LOCK",
    "JOB_LOG_DIR",
    "RUN_PROGRESS",
    "TLS_DIR",
    "ROOT_STATUS",
    "PATCH_STATUS",
    "PATCH_LOG",
    "MARKER",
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
