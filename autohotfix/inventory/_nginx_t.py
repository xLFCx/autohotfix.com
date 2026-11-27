# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Parse `nginx -T` in memory (decision 0054 r1, r4). Pure.

`-T` dumps the whole configuration, secrets included. Only `server_name`, `listen`, `root`
and `proxy_pass` inside an `http` server block are kept; every other statement is dropped as
it is read, and the text itself is never stored.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class NginxServer:
    names: tuple[str, ...]
    ports: tuple[int, ...]
    root: str | None
    proxy_pass: str | None


def _statements(text: str):
    """Yield (words, kind) with kind in `;`, `{`, `}`. Comments and quotes are honoured."""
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
        elif c in "'\"":
            quote, started = c, True
        elif c == "#":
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


def _port(arg: str) -> int | None:
    tail = arg.rsplit(":", 1)[-1] if (":" in arg and not arg.endswith("]")) else arg
    return int(tail) if tail.isascii() and tail.isdigit() and int(tail) <= 65535 else None


def parse(text: str) -> tuple[NginxServer, ...]:
    """ValueError on unbalanced braces or when no statement was read at all."""
    stack: list[str] = []
    cur: dict | None = None
    out: list[NginxServer] = []
    count = 0
    for words, kind in _statements(text):
        if kind == "{":
            name = words[0] if words else ""
            stack.append(name)
            if name == "server" and len(stack) >= 2 and stack[-2] == "http":
                cur = {"names": [], "ports": [], "root": None, "proxy": None}
        elif kind == "}":
            if not stack:
                raise ValueError("nginx -T: unbalanced braces")
            if stack.pop() == "server" and cur is not None:
                out.append(NginxServer(
                    tuple(cur["names"]), tuple(sorted(set(cur["ports"]))), cur["root"], cur["proxy"]
                ))  # fmt: skip
                cur = None
        else:
            count += 1
            if cur is None or not words:
                continue
            d, args = words[0], words[1:]
            top = stack[-1] if stack else ""
            in_server = top == "server"
            if d == "server_name" and in_server:
                cur["names"] += args
            elif d == "listen" and in_server and args and (p := _port(args[0])) is not None:
                cur["ports"].append(p)
            elif d == "root" and in_server and args:
                cur["root"] = args[0]
            elif (
                d == "proxy_pass"
                and args
                and cur["proxy"] is None
                and top in ("server", "location")
            ):
                cur["proxy"] = args[0]
    if stack:
        raise ValueError("nginx -T: unbalanced braces")
    if not count:
        raise ValueError("nginx -T: no configuration read")
    return tuple(out)
