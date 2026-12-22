# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read-only probes of a systemd unit on a target, health polling, tool preflight (decision 0019).

Every command is a fixed argv list run as the SSH user; the unit name and URL are separate
argv elements after ``--`` (decision 0043). A probe that cannot run raises ProbeFailed:
"could not look" is never reported as a state (decision 0021).
"""

from __future__ import annotations

import re
import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass

from autohotfix.config.model import Health
from autohotfix.lanes.result import Step
from autohotfix.target.reread import run_read
from autohotfix.target.runner import Result, Runner, TargetUnreachable

_SHOW_KEYS = (
    "LoadState",
    "ActiveState",
    "MainPID",
    "ExecMainStartTimestampMonotonic",
    "ControlGroup",
    "ExecStart",
)
_PID_RE = re.compile(r"pid=(\d+)")
_CODE_RE = re.compile(r"^\d{3}$")
_TOOLS = ("systemctl", "ss", "curl", "timeout", "cat", "find")
_DETAIL_MAX = 200
_CURL_NO_RUN = (2, 126, 127)  # usage error, not executable, not found


class ProbeFailed(Exception):
    """A probe could not run or returned an unexpected shape."""

    def __init__(self, unit: str, reason: str) -> None:
        super().__init__(f"{unit}: {reason}")
        self.unit = unit
        self.reason = reason


@dataclass(frozen=True)
class UnitState:
    load: str
    active: str
    main_pid: int
    start_mono: int
    exec_argv: tuple[str, ...]
    ports: frozenset[int]
    # False when the unit is active, some LISTEN line carried no process field and the probe
    # did not run as root (ss then omits it for other users' sockets), so `ports` may be
    # incomplete. As root such a socket has no process: the kernel owns it (NFS, iSCSI, SMB).
    # Task 6's verify must treat ports_known=False as a check that COULD NOT RUN, never as
    # "nothing to check". Inactive units are ports_known=True with ports=frozenset().
    ports_known: bool = True


def _run(runner: Runner, unit: str, argv: list[str], what: str, timeout: float = 30.0) -> str:
    """One read-only probe command (sent again once when the connection dropped)."""
    try:
        res: Result = run_read(runner, argv, timeout=timeout)
    except TargetUnreachable as e:
        raise ProbeFailed(unit, f"{what}: unreachable") from e
    if res.timed_out:
        raise ProbeFailed(unit, f"{what}: timed out")
    if res.overflow:
        raise ProbeFailed(unit, f"{what}: output larger than the cap")
    if res.rc != 0:
        raise ProbeFailed(unit, f"{what}: rc {res.rc}")
    return res.stdout.decode("utf-8", "replace")


def _parse_show(unit: str, text: str, keys: tuple[str, ...] = _SHOW_KEYS) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in keys:
            continue
        if key in found:
            raise ProbeFailed(unit, f"systemctl show: {key} appears twice")
        found[key] = value
    missing = [k for k in keys if k not in found]
    if missing:
        raise ProbeFailed(unit, f"systemctl show: missing {','.join(missing)}")
    return found


def _int(unit: str, key: str, value: str) -> int:
    if not value.isascii() or not value.isdigit():
        raise ProbeFailed(unit, f"systemctl show: {key} is not an integer")
    return int(value)


def _exec_argv(unit: str, value: str) -> tuple[str, ...]:
    if not value.strip():
        return ()
    marker = "argv[]="
    i = value.find(marker)
    if i < 0:
        raise ProbeFailed(unit, "systemctl show: ExecStart has no argv[]")
    rest = value[i + len(marker) :]
    j = rest.find(" ;")
    first = rest if j < 0 else rest[:j]
    try:
        return tuple(shlex.split(first))
    except ValueError as e:
        raise ProbeFailed(unit, f"ExecStart argv does not split: {e}") from e


def _listen_ports(unit: str, ss_text: str, pids: set[int]) -> tuple[frozenset[int], bool]:
    ports: set[int] = set()
    known = True
    for line in ss_text.splitlines():
        if not line.strip():
            continue
        cols = line.split(None, 5)
        if len(cols) < 5:
            raise ProbeFailed(unit, "ss: unexpected line shape")
        port_text = cols[3].rsplit(":", 1)[-1]
        if not (port_text.isascii() and port_text.isdigit()):
            raise ProbeFailed(unit, "ss: unexpected local address")
        users = cols[5] if len(cols) > 5 else ""
        if "users:(" not in users:
            known = False
            continue
        if any(int(m) in pids for m in _PID_RE.findall(users)):
            ports.add(int(port_text))
    return frozenset(ports), known


def ports_unknown(state: UnitState, allowlist: tuple[int, ...] | None) -> str | None:
    """Why this unit's port check cannot run, read before any write; None when it can, or
    when the operator turned it off (`ports: []`)."""
    if state.ports_known or allowlist == ():
        return None
    return (
        "listener owners unknown: ss showed a socket with no process and the SSH user is not "
        "root; use root or sudo, or set `ports: []` for the unit"
    )


def probe_unit(runner: Runner, unit: str) -> UnitState:
    argv = [
        "systemctl",
        "show",
        "--no-pager",
        "-p",
        ",".join(_SHOW_KEYS),
        "--",
        unit,
    ]
    show = _parse_show(unit, _run(runner, unit, argv, "systemctl show"))
    main_pid = _int(unit, "MainPID", show["MainPID"])
    start_mono = _int(
        unit, "ExecMainStartTimestampMonotonic", show["ExecMainStartTimestampMonotonic"]
    )
    exec_argv = _exec_argv(unit, show["ExecStart"])
    cg = show["ControlGroup"]
    if cg and (not cg.startswith("/") or ".." in cg.split("/")):
        raise ProbeFailed(unit, "ControlGroup is not a plain absolute path")
    ports: frozenset[int] = frozenset()
    known = True
    if show["ActiveState"] == "active" and cg:
        procs = _run(
            runner,
            unit,
            [
                "find",
                "--",
                f"/sys/fs/cgroup{cg}",
                "-name",
                "cgroup.procs",
                "-exec",
                "cat",
                "--",
                "{}",
                "+",
            ],
            "cgroup.procs",
        )
        pids: set[int] = set()
        for tok in procs.split():
            if not (tok.isascii() and tok.isdigit()):  # "²".isdigit() is True too
                raise ProbeFailed(unit, "cgroup.procs: not a pid list")
            pids.add(int(tok))
        ports, known = _listen_ports(unit, _run(runner, unit, ["ss", "-Hltnp"], "ss"), pids)
        if not known:  # as root, ss names every process: what is left is the kernel's own
            known = _run(runner, unit, ["id", "-u"], "id").strip() == "0"
    return UnitState(
        show["LoadState"], show["ActiveState"], main_pid, start_mono, exec_argv, ports, known
    )


def check_health(
    runner: Runner,
    h: Health,
    deadline_s: float = 30.0,
    every_s: float = 1.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[Step, bool]:
    """Returns (step, ran). ran=False: the check reached no verdict (unreachable, a runner
    timeout, curl rc 2/126/127, unexpected output on the last try). A curl network error or
    a wrong code is a verdict (ran=True, not ok). Decision 0021."""
    argv = [
        "curl",
        "-sS",
        "-g",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--max-time",
        "5",
        "--",
        h.url,
    ]
    start = clock()
    last = "no try ran"
    ran = False
    while True:
        try:
            res = runner.run(argv, timeout=10)
        except TargetUnreachable:  # a dropped connection is one failed try, not the verdict
            res = None
        out = "" if res is None else res.stdout.decode("ascii", "replace").strip()
        if res is None:
            last, ran = "unreachable", False
        elif res.timed_out:
            last, ran = "curl timed out", False
        elif res.overflow:
            last, ran = "output larger than the cap", False
        elif res.rc in _CURL_NO_RUN:
            last, ran = f"could not run: curl rc {res.rc}", False
        elif res.rc != 0:
            ran = True
            err = res.stderr.decode("utf-8", "replace").strip() or f"curl rc {res.rc}"
            last = err[:_DETAIL_MAX]
        elif not _CODE_RE.fullmatch(out):
            last, ran = f"unexpected curl output {out[:50]!r}", False
        elif int(out) == h.expect:
            return Step("health", True, f"{h.url} returned {out}"), True
        else:
            last, ran = f"last code {out}", True
        if clock() - start + every_s > deadline_s:
            return Step("health", False, f"{h.url}: expected {h.expect}, {last}"), ran
        sleep(every_s)


def preflight(runner: Runner) -> tuple[str, ...]:
    missing: list[str] = []
    for tool in _TOOLS:
        try:
            res = runner.run(["sh", "-c", 'command -v "$1"', "sh", tool], timeout=15)
        except TargetUnreachable as e:
            raise ProbeFailed("preflight", f"{tool}: unreachable") from e
        if res.timed_out:
            raise ProbeFailed("preflight", f"{tool}: timed out")
        if res.overflow:
            raise ProbeFailed("preflight", f"{tool}: output larger than the cap")
        if res.rc == 0:
            continue
        if res.rc in (1, 127):
            missing.append(tool)
        else:
            raise ProbeFailed("preflight", f"{tool}: rc {res.rc}")
    return tuple(missing)
