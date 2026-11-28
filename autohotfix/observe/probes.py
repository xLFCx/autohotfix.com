# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read-only observe probes: load, connections, sessions (decision 0056 r3).

Peer addresses and user names are dropped as each line is parsed. No raw line ever
reaches ``why``, an exception message or the returned data.
"""

from __future__ import annotations

import math
import re

from autohotfix.inventory.probes import Section, fail, run_ok
from autohotfix.target.runner import Runner

_TIMEOUT = 20.0  # 0056 r8
_PORT = re.compile(r"[0-9]{1,5}")
_BAD_SS = "unparseable ss line"
# an answer with no listening port is not a host with no traffic: sshd alone listens, so it
# is a probe that did not see the sockets (plan 9 final review), never folded as zero
NO_LISTEN = "ss listening: no listening ports"


def _text(runner: Runner, argv: list[str], what: str) -> tuple[str | None, str]:
    res, why = run_ok(runner, argv, what, timeout=_TIMEOUT)
    if res is None:
        return None, why
    return res.stdout.decode("utf-8", "replace"), ""


def load(runner: Runner) -> Section:
    avg, why = _text(runner, ["cat", "/proc/loadavg"], "loadavg")
    if avg is None:
        return fail(why)
    cores, why = _text(runner, ["getconf", "_NPROCESSORS_ONLN"], "getconf")
    if cores is None:
        return fail(why)
    try:
        load1 = float(avg.split()[0])
        n = int(cores.strip())
    except (ValueError, IndexError):
        return fail("loadavg: unparseable")
    if n < 1:
        return fail("getconf: no cores")
    if not math.isfinite(load1) or load1 < 0:
        return fail("loadavg: unparseable")
    return Section(True, load1 / n)


def _local_port(line: str) -> str | None:
    cols = line.split()
    if len(cols) < 4:
        return None
    local = cols[-2]  # the column before the peer, with or without a State column
    _, sep, port = local.rpartition(":")
    if not sep or not _PORT.fullmatch(port) or not 0 < int(port) < 65536:
        return None
    return str(int(port))


def _ports(text: str) -> list[str] | None:
    out: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        port = _local_port(line)
        if port is None:
            return None
        out.append(port)
    return out


def connections(runner: Runner) -> Section:
    listen, why = _text(runner, ["ss", "-Htln"], "ss listening")
    if listen is None:
        return fail(why)
    lports = _ports(listen)
    if lports is None:
        return fail(_BAD_SS)
    if not lports:
        return fail(NO_LISTEN)
    est, why = _text(runner, ["ss", "-Htn", "state", "established"], "ss established")
    if est is None:
        return fail(why)
    eports = _ports(est)
    if eports is None:
        return fail(_BAD_SS)
    counts = {p: 0 for p in lports}
    for p in eports:
        if p in counts:
            counts[p] += 1
    return Section(True, counts)


def sessions(runner: Runner) -> Section:
    out, why = _text(runner, ["who"], "who")
    if out is None:
        return fail(why)
    return Section(True, sum(1 for line in out.splitlines() if line.strip()))
