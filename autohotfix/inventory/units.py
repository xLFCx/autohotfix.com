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

_NAME_RE = re.compile(r"[A-Za-z0-9:_.@-]+\.service")
_KEYS = ("ExecStart", "WorkingDirectory", "User", "MainPID", "ActiveState", "FragmentPath")
_BATCH = 50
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


def _facts(name: str, block: str) -> ServiceFacts:
    show = _parse_show(name, block, _KEYS)
    pid = show["MainPID"]
    if not (pid.isascii() and pid.isdigit()):
        raise ProbeFailed(name, "systemctl show: MainPID is not an integer")
    return ServiceFacts(
        name,
        _exec_argv(name, show["ExecStart"]),
        show["WorkingDirectory"] or None,
        show["User"] or None,
        int(pid),
        show["ActiveState"],
        show["FragmentPath"],
    )


def services(runner: Runner) -> Section:
    res, why = run_ok(runner, _LIST, "list-units")
    if res is None:
        return fail(why)
    names: list[str] = []
    skipped: list[str] = []
    for line in res.stdout.decode("utf-8", "replace").splitlines():
        cols = line.split()
        if not cols:
            continue
        if _NAME_RE.fullmatch(cols[0]):
            names.append(cols[0])
        else:
            skipped.append(cols[0][:60])
    out: list[ServiceFacts] = []
    for i in range(0, len(names), _BATCH):
        batch = names[i : i + _BATCH]
        shown, why = run_ok(runner, [*_SHOW_HEAD, *batch], "systemctl show")
        if shown is None:
            return fail(why)
        blocks = [b for b in shown.stdout.decode("utf-8", "replace").split("\n\n") if b.strip()]
        if len(blocks) != len(batch):
            return fail(f"systemctl show: {len(blocks)} blocks for {len(batch)} units")
        try:
            out.extend(_facts(n, b) for n, b in zip(batch, blocks, strict=True))
        except ProbeFailed as e:
            return fail(str(e))
    note = f"skipped unit names not matching the safe pattern: {sorted(skipped)}" if skipped else ""
    return Section(True, tuple(out), note)


def listeners(runner: Runner, svcs: tuple[ServiceFacts, ...]) -> Section:
    res, why = run_ok(runner, ["ss", "-Htlnp"], "ss")
    if res is None:
        return fail(why)
    text = res.stdout.decode("utf-8", "replace")
    ports: dict[str, tuple[int, ...]] = {}
    unknown: list[str] = []
    try:
        for s in svcs:
            if s.active != "active" or s.main_pid <= 0:
                continue
            found, known = _listen_ports(s.name, text, {s.main_pid})
            if found:
                ports[s.name] = tuple(sorted(found))
            if not known:
                unknown.append(s.name)
    except ProbeFailed as e:
        return fail(str(e))
    note = f"ports may be incomplete (ss showed no process): {unknown}" if unknown else ""
    return Section(True, ports, note)
