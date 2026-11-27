# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Parse `apachectl -S` (decision 0054 r1, r4). Pure; keeps only vhost name and port.

`-S` shows no per-vhost DocumentRoot, so none is returned; `Main DocumentRoot` belongs to the
main server and is reported separately, never assigned to a vhost.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_NAMEVHOST = re.compile(r"^\s+port (\d{1,5}) namevhost (\S+) \(")
_SINGLE = re.compile(r"^\S+:(\d{1,5})\s+(\S+) \(")  # 2.4 single-vhost form: `*:80  name (file:1)`
_ALIAS = re.compile(r"^\s+alias (\S+)\s*$")
_MAIN_ROOT = re.compile(r'^Main DocumentRoot: "([^"]*)"\s*$')


@dataclass(frozen=True)
class ApacheS:
    vhosts: tuple[tuple[str, int], ...]
    main_root: str | None


def parse(text: str) -> ApacheS:
    """ValueError when the text is not `-S` output (no section header and no ServerRoot)."""
    vhosts: list[tuple[str, int]] = []
    main_root: str | None = None
    seen = False
    last: int | None = None
    for line in text.splitlines():
        if line.startswith(("VirtualHost configuration", "ServerRoot:")):
            seen = True
        m = _NAMEVHOST.match(line) or _SINGLE.match(line)
        if m and m.group(2) != "is" and int(m.group(1)) <= 65535:
            last = int(m.group(1))
            vhosts.append((m.group(2), last))
            continue
        a = _ALIAS.match(line)
        if a and last is not None:  # a ServerAlias is a name of the vhost above it
            vhosts.append((a.group(1), last))
            continue
        r = _MAIN_ROOT.match(line)
        if r:
            main_root = r.group(1)
    if not seen:
        raise ValueError("apachectl -S: output not recognised")
    return ApacheS(tuple(vhosts), main_root)
