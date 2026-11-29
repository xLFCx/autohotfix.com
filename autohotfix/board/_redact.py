# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Board-side redaction (decision 0068 r7): no host address and no appliance path on any page.

A recorded `why` or `reason` can quote what the world said (`ssh: connect to host 192.0.2.10
port 22: Connection refused`, `no key for host web1 in /etc/autohotfix/keys`). `build` makes
the request's two functions from the config and the board's directories (`Redactors`):

- `default`, which `html.esc` applies to every value: IP literals, dotted names and URLs
  (word edges), and the board's paths. It never touches a single-label name, so a host id,
  a link, a command, a package or `/srv/app` is never rewritten by a hostname `addr`.
- `free`, which `html.free` applies to whys, reasons and messages: the same, plus each
  single-label `addr` (no dot, not an IP literal) bounded by start or end, whitespace, `@`,
  `:`, a quote, a bracket or a comma. `/`, `.` and `-` are not edges: `/srv/app` and
  `app-web1` stay.

An `addr` that equals a host or hypervisor id is never redacted: that id is on the page
anyway. `build` also takes the open proposals: the `addr` (and a connection's `url`) of a whole
`hosts[<id>]` or `hypervisors[<id>]` value is redacted as `<address of <id>>` before the config
knows that id (decision 0070 r2), and so is a `hosts[<id>]` proposal's evidence `addr`.

A label this module wrote (`<address of web1>`, `<state>`) is never rewritten again, so
redacting twice is the same as once. The state file is always redacted; its directory
only when no configured tree path lies under it, as written or resolved (a tree
`/srv/site` keeps `/srv`).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

# An address ends at a word edge: `192.0.2.1` is never taken out of `192.0.2.10` or `192.0.2.1.5`.
_A_BEFORE = r"(?<![0-9A-Za-z_])(?<![0-9]\.)"
_A_AFTER = r"(?![0-9A-Za-z_])(?!\.[0-9])"
# A single-label name, in free text only: start or end, whitespace, @ : quotes brackets comma.
_EDGE = r"\s@:'\"`()\[\]{}<>,"
_S_BEFORE = rf"(?<![^{_EDGE}])"
_S_AFTER = rf"(?![^{_EDGE}])"
_SINGLE = re.compile(r"[A-Za-z0-9_-]+")  # no dot and no colon: never an IP literal
# A path starts at a `/` that is not inside a longer path or word and does not run into a name.
_P_BEFORE = r"(?<![0-9A-Za-z_./-])"
_P_AFTER = r"(?![0-9A-Za-z_-])"
# The keys directory is not in the config: its two quoted forms are matched by shape.
_KEY_FILE = re.compile(r"(key file )(/\S*?/)?([^/\s]+?)(: )")
_NO_KEY = re.compile(r"(no key for host \S+ in )(/\S+)")
# The fixed labels this module writes; with the address labels of the configured ids, they
# are split out before every step so a label is never rewritten. Only labels it can emit:
# a recorded `<address of 192.0.2.10>` is not one, and its address is still redacted.
_FIXED = ("<config-dir>", "<secrets-dir>", "<state-dir>", "<state>", "<keys-dir>")
# The SQLite files beside the state file: redacted wherever the state file is (N2).
_SIBLINGS = ("-wal", "-shm", "-journal")
# A whole host or connection proposal (0070 r2): `hosts[<id>]` or `hypervisors[<id>]`.
_WHOLE = re.compile(r"(hosts|hypervisors)\[([^\[\]]+)\]")


class Redactors(NamedTuple):
    """The request's two redactors; calling it is the default one."""

    default: Callable[[str], str]
    free: Callable[[str], str]

    def __call__(self, text: str) -> str:
        return self.default(text)


def _alt(pairs: dict[str, str], before: str, after: str) -> Callable[[str], str] | None:
    if not pairs:
        return None
    keys = sorted(pairs, key=len, reverse=True)  # longest first: a prefix never wins
    rx = re.compile(
        before + "(" + "|".join(re.escape(k) for k in keys) + ")" + after, re.IGNORECASE
    )
    low = {k.lower(): v for k, v in pairs.items()}
    return lambda text: rx.sub(lambda m: low[m[0].lower()], text)


def _forms(p: Path) -> set[str]:
    out = {str(p)}
    try:
        out.add(str(p.resolve()))
    except (OSError, RuntimeError):  # RuntimeError: a symlink loop on Python 3.12 (0068)
        pass
    return {s for s in out if s.startswith("/") and len(s) > 1}


def _tree_forms(trees: tuple[str, ...]) -> set[str]:
    """Each tree path as written and resolved (a failed resolve leaves the written form)."""
    out = set(trees)
    for t in trees:
        try:
            out.add(str(Path(t).resolve()))
        except (OSError, RuntimeError):  # a symlink loop raises RuntimeError on 3.12 (0068)
            pass
    return out


def _under(tree: str, d: str) -> bool:
    d = d.rstrip("/")
    return tree == d or tree.startswith(d + "/")


def _paths(ctx, trees: tuple[str, ...] = ()) -> dict[str, str]:
    state_dir = _forms(Path(ctx.state.parent))
    if any(_under(t, d) for t in _tree_forms(trees) for d in state_dir):
        state_dir = set()  # a tree lives under it: its paths stay readable (N2)
    named = [
        (_forms(Path(ctx.config_dir)), "<config-dir>"),
        (_forms(Path(ctx.secrets_dir)), "<secrets-dir>"),
        (state_dir, "<state-dir>"),
        (_forms(Path(ctx.state)), "<state>"),  # always, and longer than its directory
    ]
    out = {s: label for forms, label in named for s in forms}
    for s in _forms(Path(ctx.state)):
        out |= {s + x: "<state>" + x for x in _SIBLINGS}
    return out


def _connection(out: dict[str, str], cid: str, addr: object, url: object) -> None:
    label = f"<address of {cid}>"
    for v in (addr, url):
        if isinstance(v, str) and v:
            out[v] = label
    try:
        name = urlsplit(url).hostname if isinstance(url, str) and url else None
    except ValueError:  # a malformed url in a proposal: the whole url is still taken
        name = None
    if name:
        out[name] = label


def _proposed(proposals) -> tuple[dict[str, str], set[str]]:
    """The addresses in whole `hosts[<id>]` and `hypervisors[<id>]` proposal values, and
    those ids (decision 0070 r2): redacted before the config knows the id. A `hosts[<id>]`
    proposal's evidence `addr` too: an import records it there, and the removal steps prefer
    it to the value's (`undo.from_proposal`)."""
    out: dict[str, str] = {}
    ids: set[str] = set()
    for p in proposals:
        m = _WHOLE.fullmatch(p.path) if isinstance(p.path, str) else None
        if m is None:
            continue
        ev = getattr(p, "evidence", None)
        if m[1] == "hosts" and isinstance(ev, dict):
            ids.add(m[2])
            _connection(out, m[2], ev.get("addr"), None)
        if not isinstance(p.value, dict):
            continue
        ids.add(m[2])
        url = p.value.get("url") if m[1] == "hypervisors" else None
        _connection(out, m[2], p.value.get("addr"), url)
    return out, ids


def _addresses(cfg, proposals=()) -> dict[str, str]:
    """Config addresses always win: a proposal id filters only the proposals' own addresses,
    so an open `hypervisors[<web1's addr>]` never un-redacts web1 (fix round 1 I2)."""
    out: dict[str, str] = {}
    for h in cfg.hosts:
        out[h.addr] = f"<address of {h.id}>"
    hyps = tuple(getattr(cfg, "hypervisors", ()))
    for c in hyps:
        _connection(out, c.id, c.addr, c.url)
    ids = {str(x.id).lower() for x in (*cfg.hosts, *hyps)}
    mine = {k: v for k, v in out.items() if k and k.lower() not in ids}
    proposed, pids = _proposed(proposals)
    skip = ids | {i.lower() for i in pids}
    theirs = {k: v for k, v in proposed.items() if k and k.lower() not in skip}
    return theirs | mine


def _trees(cfg) -> tuple[str, ...]:
    return tuple(str(t.path) for h in cfg.hosts for t in getattr(h, "trees", ()))


def _chain(labels: re.Pattern, *steps: Callable[[str], str] | None) -> Callable[[str], str]:
    live = [s for s in steps if s is not None]

    def redact(text: str) -> str:
        for step in live:
            parts = labels.split(text)  # odd indexes are labels: kept as they are
            text = "".join(p if i % 2 else step(p) for i, p in enumerate(parts))
        return text

    return redact


def _make(addresses: dict[str, str], paths: dict[str, str]) -> Redactors:
    single = {k: v for k, v in addresses.items() if _SINGLE.fullmatch(k)}
    wide = {k: v for k, v in addresses.items() if k not in single}

    def keys(text: str) -> str:
        text = _NO_KEY.sub(r"\1<keys-dir>", text)
        return _KEY_FILE.sub(lambda m: f"{m[1]}<keys-dir>/{m[3]}{m[4]}", text)

    emitted = sorted({*_FIXED, *addresses.values()}, key=len, reverse=True)
    labels = re.compile("(" + "|".join(re.escape(x) for x in emitted) + ")")
    common = (labels, keys, _alt(paths, _P_BEFORE, _P_AFTER), _alt(wide, _A_BEFORE, _A_AFTER))
    return Redactors(_chain(*common), _chain(*common, _alt(single, _S_BEFORE, _S_AFTER)))


def paths_only(ctx) -> Redactors:
    """Before the config is read (a cannot-tell page): the directories alone."""
    return _make({}, _paths(ctx))


def build(cfg, ctx, proposals: list | None = None) -> Redactors:
    """The request's redactors: every host and hypervisor address, those in the open
    proposals (0070 r2), every board directory."""
    return _make(_addresses(cfg, proposals or ()), _paths(ctx, _trees(cfg)))
