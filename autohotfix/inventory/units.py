# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Service and listener probes (decision 0054 r1, r5).

Unit names reach argv only after a fixed-pattern fullmatch (decision 0043). `ss` lines carry
a pid only when the probe may see the socket's process: a unit whose listeners could not all
be attributed is reported as such, never as "no ports".
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from autohotfix.inventory.probes import Section, fail, run_ok
from autohotfix.pickup.probe import ProbeFailed, _exec_argv, _listen_ports, _parse_show
from autohotfix.target.runner import Runner

_PID_RE = re.compile(r"pid=(\d+)")
_NAME_RE = re.compile(r"[A-Za-z0-9:_.@-]+\.service")
# ExecStart must stay FIRST: _facts reads every other key as _KEYS[1:].
_KEYS = ("ExecStart", "WorkingDirectory", "User", "MainPID", "ActiveState", "FragmentPath")
_BATCH = 50
# A removed unit stays "not-found failed" until reset-failed or a reboot: it runs nothing.
_STOPPED = ("inactive", "failed")
_SHOW_HEAD = ["systemctl", "show", "--no-pager", "-p", ",".join(_KEYS), "--"]
_LIST = ["systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend"]


@dataclass(frozen=True)
class ServiceFacts:
    name: str
    exec_argv: tuple[str, ...]
    workdir: str | None
    user: str | None
    main_pid: int
    active: str
    fragment: str


@dataclass(frozen=True)
class ServiceList:
    services: tuple[ServiceFacts, ...]
    skipped: tuple[str, ...] = ()


@dataclass(frozen=True)
class Listeners:
    ports: dict[str, tuple[int, ...]]
    unattributed: tuple[str, ...] = ()


class _SeveralExecStart(Exception):
    """A unit with more than one ExecStart (a oneshot): its command is not read."""


def _facts(name: str, block: str) -> ServiceFacts:
    """No ExecStart (e.g. systemd-reboot.service) is an empty command; several raise
    _SeveralExecStart; every other key must appear exactly once."""
    lines = block.splitlines()
    execs = [ln.partition("=")[2] for ln in lines if ln.partition("=")[0] == "ExecStart"]
    if len(execs) > 1:
        raise _SeveralExecStart(name)
    # _KEYS[1:] is every key but ExecStart: this relies on ExecStart staying first in _KEYS.
    show = _parse_show(name, "\n".join(lines), _KEYS[1:])
    pid = show["MainPID"]
    if not (pid.isascii() and pid.isdigit()):
        raise ProbeFailed(name, "systemctl show: MainPID is not an integer")
    return ServiceFacts(
        name,
        _exec_argv(name, execs[0]) if execs else (),
        show["WorkingDirectory"] or None,
        show["User"] or None,
        int(pid),
        show["ActiveState"],
        show["FragmentPath"],
    )


def _read_all(batch: list[str], blocks: list[str], out: list, several: list[str]) -> None:
    for n, b in zip(batch, blocks, strict=True):
        try:
            out.append(_facts(n, b))
        except _SeveralExecStart:
            several.append(n)


def services(runner: Runner) -> Section:
    res, why = run_ok(runner, _LIST, "list-units")
    if res is None:
        return fail(why)
    names: list[str] = []
    skipped: list[str] = []
    unloaded: list[str] = []  # not-found, masked, ...: no unit file to read, and stopped
    running: list[str] = []  # not loaded but still running: its tree mapping is unknown
    for line in res.stdout.decode("utf-8", "replace").splitlines():
        cols = line.split()
        if not cols:
            continue
        if len(cols) < 4:  # UNIT LOAD ACTIVE SUB [DESCRIPTION]
            return fail(f"list-units: unexpected line shape ({len(cols)} columns)")
        if not _NAME_RE.fullmatch(cols[0]):
            skipped.append(cols[0][:60])
        elif cols[1] != "loaded" and cols[2] not in _STOPPED:
            running.append(f"{cols[1][:20]} but {cols[2][:20]}: {cols[0]}")
        elif cols[1] != "loaded":
            unloaded.append(cols[0])
        else:
            names.append(cols[0])
    if running:
        # Its command cannot be read, so any tree may be imported by it: no tree or unit
        # proposal can be complete (fix round 1; a partial result must not read as complete).
        return fail(f"units not loaded but running, command unknown: {sorted(running)}")
    out: list[ServiceFacts] = []
    several: list[str] = []
    for i in range(0, len(names), _BATCH):
        batch = names[i : i + _BATCH]
        shown, why = run_ok(runner, [*_SHOW_HEAD, *batch], "systemctl show")
        if shown is None:
            return fail(why)
        blocks = [b for b in shown.stdout.decode("utf-8", "replace").split("\n\n") if b.strip()]
        if len(blocks) != len(batch):
            return fail(f"systemctl show: {len(blocks)} blocks for {len(batch)} units")
        try:
            _read_all(batch, blocks, out, several)
        except ProbeFailed as e:
            return fail(str(e))
    notes = (
        [f"skipped unit names not matching the safe pattern: {sorted(skipped)}"] if skipped else []
    )
    if unloaded:
        notes.append(f"units not loaded, not read: {sorted(unloaded)}")
    if several:
        notes.append(f"units with several ExecStart, command not read: {sorted(several)}")
    return Section(True, ServiceList(tuple(out), tuple(skipped)), "; ".join(notes))


def _line_port_pids(line: str) -> tuple[str, set[int]]:
    cols = line.split(None, 5)
    port = cols[3].rsplit(":", 1)[-1]
    return port, {int(m) for m in _PID_RE.findall(cols[5] if len(cols) > 5 else "")}


def listeners(runner: Runner, svcs: tuple[ServiceFacts, ...]) -> Section:
    """Ports per unit, attributed by MainPID only (no cgroup walk: that is a command outside
    decision 0054 r1's fixed set). A listener owned by a child process, or whose process ss
    could not show, is reported by port and pid, never dropped: a partial result must not
    read as complete."""
    res, why = run_ok(runner, ["ss", "-Htlnp"], "ss")
    if res is None:
        return fail(why)
    text = res.stdout.decode("utf-8", "replace")
    live = {s.main_pid: s.name for s in svcs if s.active == "active" and s.main_pid > 0}
    ports: dict[str, set[int]] = {}
    notes: list[str] = []
    try:
        for line in (ln for ln in text.splitlines() if ln.strip()):
            found, known = _listen_ports("ss", line, set(live))
            port, pids = _line_port_pids(line)
            if not known:
                notes.append(f"port {port}: ss showed no process")
            elif found:
                for p in pids & set(live):
                    ports.setdefault(live[p], set()).add(int(port))
            elif not pids:
                notes.append(f"port {port}: ss showed no pid")
            else:
                notes.append(f"port {port} pid {','.join(map(str, sorted(pids)))}")
    except ProbeFailed as e:
        return fail(str(e))
    notes = list(dict.fromkeys(notes))
    out = Listeners({u: tuple(sorted(p)) for u, p in ports.items()}, tuple(notes))
    note = ""
    if notes:
        note = "attributed by MainPID only; unattributed listener(s): " + "; ".join(notes)
    return Section(True, out, note)
