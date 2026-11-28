# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Board-side redaction (decision 0068 r7): no host address and no appliance path on any page.

A recorded `why` or `reason` can quote what the world said (`ssh: connect to host 192.0.2.10
port 22: Connection refused`, `no key for host web1 in /etc/autohotfix/keys`). `build` makes ONE
function per request from the config and the board's directories; `html.esc` applies it to every
value before escaping (see `html.redacting`), so a page cannot forget it.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

# An address ends at a word edge, and `192.0.2.1` is never taken out of `192.0.2.10` or `192.0.2.1.5`.
_A_BEFORE = r"(?<![0-9A-Za-z_])(?<![0-9]\.)"
_A_AFTER = r"(?![0-9A-Za-z_])(?!\.[0-9])"
# A path starts at a `/` that is not inside a longer path or word and does not run into a name.
_P_BEFORE = r"(?<![0-9A-Za-z_./-])"
_P_AFTER = r"(?![0-9A-Za-z_-])"
# The keys directory is not in the config: its two quoted forms are matched by shape.
_KEY_FILE = re.compile(r"(key file )(/\S*?/)?([^/\s]+?)(: )")
_NO_KEY = re.compile(r"(no key for host \S+ in )(/\S+)")


def _alt(pairs: dict[str, str], before: str, after: str) -> re.Pattern | None:
    if not pairs:
        return None
    keys = sorted(pairs, key=len, reverse=True)  # longest first: a prefix never wins
    return re.compile(
        before + "(" + "|".join(re.escape(k) for k in keys) + ")" + after, re.IGNORECASE
    )


def _forms(p: Path) -> set[str]:
    out = {str(p)}
    try:
        out.add(str(p.resolve()))
    except OSError:
        pass
    return {s for s in out if s.startswith("/") and len(s) > 1}


def _paths(ctx) -> dict[str, str]:
    named = [
        (ctx.config_dir, "<config-dir>"),
        (ctx.secrets_dir, "<secrets-dir>"),
        (ctx.state.parent, "<state-dir>"),
        (ctx.state, "<state>"),
    ]
    return {s: label for p, label in named for s in _forms(Path(p))}


def _addresses(cfg) -> dict[str, str]:
    out: dict[str, str] = {}
    for h in cfg.hosts:
        out[h.addr] = f"<address of {h.id}>"
    for c in getattr(cfg, "hypervisors", ()):
        label = f"<address of {c.id}>"
        for v in (c.addr, c.url):
            if v:
                out[v] = label
        if c.url and (name := urlsplit(c.url).hostname):
            out[name] = label
    return {k: v for k, v in out.items() if k}


def _make(addresses: dict[str, str], paths: dict[str, str]) -> Callable[[str], str]:
    a = _alt(addresses, _A_BEFORE, _A_AFTER)
    p = _alt(paths, _P_BEFORE, _P_AFTER)
    amap = {k.lower(): v for k, v in addresses.items()}
    pmap = {k.lower(): v for k, v in paths.items()}

    def redact(text: str) -> str:
        text = _NO_KEY.sub(r"\1<keys-dir>", text)
        text = _KEY_FILE.sub(lambda m: f"{m[1]}<keys-dir>/{m[3]}{m[4]}", text)
        if p is not None:
            text = p.sub(lambda m: pmap[m[0].lower()], text)
        if a is not None:
            text = a.sub(lambda m: amap[m[0].lower()], text)
        return text

    return redact


def paths_only(ctx) -> Callable[[str], str]:
    """Before the config is read (a cannot-tell page): the directories alone."""
    return _make({}, _paths(ctx))


def build(cfg, ctx) -> Callable[[str], str]:
    """The request's redactor: every host and hypervisor address, every board directory."""
    return _make(_addresses(cfg), _paths(ctx))
