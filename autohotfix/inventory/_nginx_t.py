# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Parse `nginx -T` in memory (decision 0054 r1, r4). Pure.

`-T` dumps the whole configuration, secrets included. It does NOT expand includes inline: each
file follows the main config under a `# configuration file <path>:` marker. The dump is split
on those markers and `include` directives are resolved against the marker paths (relative ones
against the main file's directory, as nginx does), so every server's context is known.

Only `server_name`, `listen`, `root` and `proxy_pass` inside an `http` server block are kept;
every other statement is dropped as it is read, and the text itself is never stored. A file
that no include reaches has its servers counted as "context unknown", never as vhosts.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
from dataclasses import dataclass, field

_MARKER = re.compile(r"^# configuration file (.+):$", re.MULTILINE)
_MAX_DEPTH = 8


@dataclass(frozen=True)
class NginxServer:
    names: tuple[str, ...]
    listens: tuple[tuple[int, bool], ...]  # (port, ssl)
    unix_only: bool
    root: str | None  # server-level root only
    proxy_pass: str | None  # server level or `location /` / `location = /` only
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class NginxT:
    servers: tuple[NginxServer, ...]
    unknown: tuple[str, ...] = field(default=())  # "context unknown: ..." notes


Node = tuple  # ("s", words) | ("b", words, children)


def _statements(text: str):
    """Yield (words, kind) with kind in `;`, `{`, `}`. Quotes and backslashes are honoured;
    `#` starts a comment only at the start of a token."""
    words: list[str] = []
    cur: list[str] = []
    quote = ""
    started = False
    i, n = 0, len(text)

    def flush() -> None:
        nonlocal started
        if started:
            words.append("".join(cur))
        cur.clear()
        started = False

    while i < n:
        c = text[i]
        if quote:
            if c == "\\" and i + 1 < n:
                cur.append(text[i + 1])
                i += 1
            elif c == quote:
                quote = ""
            else:
                cur.append(c)
        elif c == "\\" and i + 1 < n:
            cur.append(text[i + 1])
            started = True
            i += 1
        elif c in "'\"":
            quote, started = c, True
        elif c == "#" and not started:
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif c.isspace():
            flush()
        elif c in ";{}":
            flush()
            yield words, c
            words = []
        else:
            cur.append(c)
            started = True
        i += 1
    flush()
    if quote or words:
        raise ValueError("nginx -T: unterminated statement or quote")


def _tree(text: str) -> list[Node]:
    root: list[Node] = []
    stack: list[tuple[list[str], list[Node]]] = []
    cur = root
    for words, kind in _statements(text):
        if kind == "{":
            kids: list[Node] = []
            cur.append(("b", words, kids))
            stack.append((words, cur))
            cur = kids
        elif kind == "}":
            if not stack:
                raise ValueError("nginx -T: unbalanced braces")
            cur = stack.pop()[1]
        elif words:
            cur.append(("s", words))
    if stack:
        raise ValueError("nginx -T: unbalanced braces")
    return root


def _port(arg: str) -> int | None:
    tail = arg.rsplit(":", 1)[-1] if (":" in arg and not arg.endswith("]")) else arg
    return int(tail) if tail.isascii() and tail.isdigit() and int(tail) <= 65535 else None


def _has_include(nodes: list[Node]) -> bool:
    return any(
        (nd[0] == "s" and nd[1][0] == "include") or (nd[0] == "b" and _has_include(nd[2]))
        for nd in nodes
    )


class _Dump:
    def __init__(self, text: str) -> None:
        marks = list(_MARKER.finditer(text))
        self.files: dict[str, list[Node]] = {}
        self.order: list[str] = []
        if not marks:  # no markers: the whole text is the main file
            self.order.append("")
            self.files[""] = _tree(text)
            if _has_include(self.files[""]):
                raise ValueError("nginx -T: no file markers, includes cannot be resolved")
        for k, m in enumerate(marks):
            end = marks[k + 1].start() if k + 1 < len(marks) else len(text)
            path = m.group(1)
            if path not in self.files:
                self.order.append(path)
                self.files[path] = _tree(text[m.end() : end])
        self.conf_dir = posixpath.dirname(self.order[0]) if self.order else ""
        self.visited: set[str] = set()

    def includes(self, pattern: str) -> list[str]:
        pat = pattern if pattern.startswith("/") else posixpath.join(self.conf_dir, pattern)
        pat = posixpath.normpath(pat)
        out = []
        for p in sorted(self.files):
            if p and p.count("/") == pat.count("/") and fnmatch.fnmatchcase(p, pat):
                out.append(p)
        return out

    def expand(self, nodes: list[Node], depth: int):
        """Nodes with every `include` replaced by the included file's nodes, recursively."""
        for nd in nodes:
            if nd[0] == "s" and nd[1][0] == "include" and len(nd[1]) == 2:
                if depth >= _MAX_DEPTH:
                    raise ValueError("nginx -T: include nesting too deep")
                for p in self.includes(nd[1][1]):
                    self.visited.add(p)
                    yield from self.expand(self.files[p], depth + 1)
            else:
                yield nd


def _server(dump: _Dump, nodes: list[Node]) -> NginxServer:
    names: list[str] = []
    listens: list[tuple[int, bool]] = []
    unix = False
    root: str | None = None
    proxy: str | None = None
    loc_root = False
    notes: list[str] = []
    for nd in dump.expand(nodes, 1):
        if nd[0] == "s":
            d, args = nd[1][0], nd[1][1:]
            if d == "server_name":
                names += args
            elif d == "listen" and args:
                if args[0].startswith("unix:"):
                    unix = True
                elif (p := _port(args[0])) is not None:
                    listens.append((p, "ssl" in args[1:]))
            elif d == "root" and args:
                root = args[0]
            elif d == "proxy_pass" and args and proxy is None:
                proxy = args[0]
        elif nd[1] and nd[1][0] == "location":
            loc = nd[1][1:]
            top = loc in (["/"], ["=", "/"])
            for sub in dump.expand(nd[2], 1):
                if sub[0] != "s" or not sub[1]:
                    continue
                if sub[1][0] == "proxy_pass" and len(sub[1]) > 1:
                    if top and proxy is None:
                        proxy = sub[1][1]
                    elif not top:
                        notes.append("proxy_pass in a non-root location not linked")
                elif sub[1][0] == "root" and top:
                    loc_root = True
    if root is None and loc_root:
        notes.append("root only in location /: tree not inferred")
    return NginxServer(
        tuple(names), tuple(listens), unix and not listens, root, proxy, tuple(notes)
    )


def _walk(dump: _Dump, nodes: list[Node], ctx: list[str], out: list[NginxServer]) -> None:
    for nd in dump.expand(nodes, 1):
        if nd[0] != "b" or not nd[1]:
            continue
        if nd[1][0] == "server":
            if ctx and ctx[-1] == "http":
                out.append(_server(dump, nd[2]))
        else:
            _walk(dump, nd[2], [*ctx, nd[1][0]], out)


def _count_servers(nodes: list[Node]) -> int:
    n = 0
    for nd in nodes:
        if nd[0] == "b":
            n += (nd[1][:1] == ["server"]) + _count_servers(nd[2])
    return n


def parse(text: str) -> NginxT:
    """ValueError on unbalanced braces or when no statement was read at all."""
    dump = _Dump(text)
    if not dump.order or not any(dump.files.values()):
        raise ValueError("nginx -T: no configuration read")
    main = dump.order[0]
    out: list[NginxServer] = []
    _walk(dump, dump.files[main], [], out)
    unknown = []
    for p in dump.order[1:]:
        if p not in dump.visited and (n := _count_servers(dump.files[p])):
            unknown.append(
                f"nginx context unknown: {n} server block(s) in {p} (not reached by include)"
            )
    return NginxT(tuple(out), tuple(unknown))
