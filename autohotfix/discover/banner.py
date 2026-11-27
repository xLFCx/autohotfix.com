# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""SSH identification-line parsing and the OS hint (decision 0052 rules 2 and 4)."""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_LINE = 255
_DEBIAN = re.compile(r"^Debian-\S*\+deb(12|13)(?:u\d+)?\b")
_OPENSSH = re.compile(r"^OpenSSH_(\d+\.\d+)")
_UBUNTU_BY_SSH = {"8.9": "ubuntu-22.04", "9.6": "ubuntu-24.04"}


@dataclass(frozen=True)
class Banner:
    ok: bool
    software: str = ""
    comment: str = ""
    os_guess: str = "unknown"
    why: str = ""


def _bad(why: str) -> Banner:
    return Banner(False, why=why)


def os_guess(software: str, comment: str) -> str:
    m = _DEBIAN.match(comment)
    if m:
        return f"debian-{m.group(1)}"
    if comment.startswith("Ubuntu-"):
        v = _OPENSSH.match(software)
        if v:
            return _UBUNTU_BY_SSH.get(v.group(1), "unknown")
    return "unknown"


def parse(line: bytes) -> Banner:
    if len(line) > MAX_LINE:
        return _bad(f"identification line longer than {MAX_LINE} bytes")
    try:
        text = line.decode("ascii")
    except UnicodeDecodeError:
        return _bad("identification line is not ASCII")
    text = text.rstrip("\r\n")
    if not text.startswith("SSH-2.0-"):
        return _bad("not an SSH-2.0 identification line")
    rest = text[len("SSH-2.0-") :]
    software, _, comment = rest.partition(" ")
    if not software:
        return _bad("empty software version")
    return Banner(True, software, comment, os_guess(software, comment))
