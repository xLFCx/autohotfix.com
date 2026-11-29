# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A command the appliance runs as root must not be editable by anyone but root.

Decision 0012 keeps package work out of root's hands; the few commands that DO run as root
(a graceful pickup script, a web server's configtest/reload) are only as safe as the file
and every directory above it. ``check_root_cmd`` stats them as the SSH user and says why
one is unsafe. Two chains are checked (a parent a user can write could swap a symlink, and
a symlink target in a user-owned tree is user-editable): the path as given (or as ``command
-v`` resolved it), and its canonical path from ``readlink -f``. Every value is its own argv
element (decision 0043). A check that cannot run is "cannot check ..." (decision 0021), which
the caller treats as did_not_run with all_checks_ran False; this module never raises.

``check_root_argvs`` checks whole commands (final review I4): argv0 and EVERY absolute-path
argument (and the ``/path`` of every ``--opt=/path`` value) must pass ``check_root_cmd`` (each
path once), and an option's attached ``/path`` (``-c/path``); any other argument holding a
``/`` that is not absolute is refused outright. Launchers (env, the shells, sudo, timeout,
xargs, nsenter, systemd-run, ssh, ...) run whatever their arguments
say, so they are refused as argv0 outright; awk is one too; an interpreter (python, perl, node,
ruby, php, lua, tclsh) is allowed only as ``<interp> /absolute/script [args]`` (no option before the
script). The same rules apply to the RESOLVED basename of argv0, so a root-owned link to a shell is
refused. Shape refusals of the given name are verdicts made before any runner call.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Sequence

from autohotfix.target.runner import Runner, TargetUnreachable

_TIMEOUT = 30.0
_LAUNCHERS = frozenset(
    [
        "env",
        "awk",
        "gawk",
        "mawk",
        "sh",
        "bash",
        "dash",
        "ash",
        "zsh",
        "ksh",
        "mksh",
        "fish",
        "csh",
        "tcsh",
        "sudo",
        "doas",
        "su",
        "runuser",
        "chroot",
        "nice",
        "ionice",
        "nohup",
        "setsid",
        "stdbuf",
        "taskset",
        "timeout",
        "xargs",
        "flock",
        "busybox",
        "watch",
        "script",
        "unbuffer",
        "nsenter",
        "unshare",
        "systemd-run",
        "ssh",
        "eatmydata",
    ]
)
_INTERP_RE = re.compile(r"(python|perl|ruby|php|lua|tclsh)[0-9.]*|node|nodejs")
_INLINE_LONG = ("--eval", "--print", "--exec", "--command")


class _Cannot(Exception):
    """A step could not run or its output could not be read."""


class _NotFound(Exception):
    """argv0 does not resolve to an absolute path on the host."""


def _run(runner: Runner, argv: list[str]) -> str:
    try:
        res = runner.run(argv, timeout=_TIMEOUT)
    except TargetUnreachable as e:
        raise _Cannot(f"{argv[0]}: target unreachable ({e})") from e
    if res.timed_out:
        raise _Cannot(f"{argv[0]} timed out")
    if res.overflow:
        raise _Cannot(f"{argv[0]} output larger than the cap")
    if res.rc != 0:
        raise _Cannot(f"{argv[0]} exited {res.rc}")
    return res.stdout.decode("utf-8", "replace")


def _chain(path: str) -> list[str]:
    """The file, then every parent directory up to ``/``."""
    out = [path]
    cur = path
    while True:  # stop at dirname's fixed point: "/" and also "//" (decision 0021: never hang)
        parent = posixpath.dirname(cur) or "/"
        if parent == cur:
            return out
        out.append(parent)
        cur = parent


def _unsafe_in(runner: Runner, path: str) -> str | None:
    paths = _chain(path)
    text = _run(runner, ["stat", "-L", "-c", "%u %a %n", "--", *paths])
    rows = text.splitlines()
    if len(rows) != len(paths):
        raise _Cannot(f"stat answered {len(rows)} lines for {len(paths)} paths")
    for asked, row in zip(paths, rows, strict=True):
        parts = row.split(None, 2)  # the name may hold spaces
        if len(parts) != 3:
            raise _Cannot(f"unparseable stat line {row!r}")
        try:
            uid, mode = int(parts[0]), int(parts[1], 8)
        except ValueError as e:
            raise _Cannot(f"unparseable stat line {row!r}") from e
        if uid != 0 or mode & 0o022:
            return f"{asked} is writable by a non-root user; it runs as root"
    return None


def _resolve(runner: Runner, argv0: str) -> str:
    if argv0.startswith("/"):
        return argv0
    try:
        res = runner.run(["sh", "-c", 'command -v "$1"', "sh", argv0], timeout=_TIMEOUT)
    except TargetUnreachable as e:
        raise _Cannot(f"target unreachable ({e})") from e
    if res.overflow:
        raise _Cannot("command -v output larger than the cap")
    if res.timed_out or res.rc not in (0, 1):
        raise _Cannot(f"command -v exited {res.rc}")
    out = res.stdout.decode("utf-8", "replace").strip()
    if res.rc != 0 or not out.startswith("/"):
        raise _NotFound
    return out


def check_root_cmd(runner: Runner, argv0: str, names: list[str] | None = None) -> str | None:
    """None when safe, else the reason. Runs as the SSH user; never raises. ``names``, when
    given, receives the basenames of the resolved path and its canonical path."""
    try:
        path = _resolve(runner, argv0)
        if names is not None:
            names.append(posixpath.basename(path))
        why = _unsafe_in(runner, path)
        if why is not None:
            return why
        canon = _run(runner, ["readlink", "-f", "--", path]).strip()
        if not canon.startswith("/"):
            raise _Cannot(f"readlink answered {canon!r}")
        if names is not None:
            names.append(posixpath.basename(canon))
        if canon != path:
            return _unsafe_in(runner, canon)
        return None
    except _NotFound:
        return f"{argv0} not found on host"
    except _Cannot as e:
        return f"cannot check {argv0}: {e}"


def _shape(argv: Sequence[str], resolved: Sequence[str] = ()) -> str | None:
    """A refusal by the command's shape alone, or None. ``resolved`` are basenames argv0
    resolved to (empty before any lookup, so the given name alone is judged)."""
    if not argv:
        return "empty root-run command"
    names = [posixpath.basename(argv[0]), *resolved]
    if any(n in _LAUNCHERS for n in names):
        return f"{argv[0]} runs another command; point the config at that command"
    if any(_INTERP_RE.fullmatch(n) for n in names):
        if any(a.startswith(_INLINE_LONG) for a in argv[1:]):
            return f"{argv[0]} runs inline code as root; name a root-owned script file"
        if len(argv) < 2 or not argv[1].startswith("/"):
            return (
                f"{argv[0]}: only `{argv[0]} /absolute/script [args]` is allowed; "
                "wrap other forms in a root-owned script"
            )
    for a in argv[1:]:
        if "/" in a and not a.startswith("/") and not _attached_abs(a):
            return f"{a}: use absolute paths in root-run commands"
    return None


def _attached_abs(a: str) -> bool:
    """An option whose value is an absolute path right after ``=`` or a short option letter
    (``--opt=/p``, ``-c/p``). Anything else with a ``/`` is relative or ambiguous."""
    i = a.index("/")
    return a.startswith("-") and (a[i - 1] == "=" or (i == 2 and a[1] != "-"))


def _abs_paths(argv: Sequence[str]) -> list[str]:
    """argv0, every absolute argument, the ``/path`` after any ``=`` (``--opt=/path``) and
    the value of an option with a ``/`` from its first ``/`` (``-c/path``, final review I4)."""
    out = [argv[0]]
    for a in argv[1:]:
        if a.startswith("/"):
            out.append(a)
        elif a.startswith("-") and "/" in a:
            out.append(a[a.index("/") :])
        out.extend(a[i + 1 :] for i, c in enumerate(a) if c == "=" and a[i + 1 :].startswith("/"))
    return out


def check_root_argvs(runner: Runner, argvs: Sequence[Sequence[str]]) -> str | None:
    """None when every command is safe to run as root, else the first reason. Shapes are
    judged first (no runner call); then argv0 and each absolute-path argument, each distinct
    path once, in order. Never raises."""
    for argv in argvs:
        why = _shape(argv)
        if why is not None:
            return why
    paths = [p for argv in argvs for p in _abs_paths(argv)]
    for path in dict.fromkeys(paths):
        names: list[str] = []
        why = check_root_cmd(runner, path, names)
        if why is not None:
            return why
        for argv in argvs:  # the resolved name of a command is judged like its given one
            why = _shape(argv, names) if argv[0] == path else None
            if why is not None:
                return why
    return None
