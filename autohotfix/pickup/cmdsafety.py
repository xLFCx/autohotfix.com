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
"""

from __future__ import annotations

import posixpath

from autohotfix.target.runner import Runner, TargetUnreachable

_TIMEOUT = 30.0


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


def check_root_cmd(runner: Runner, argv0: str) -> str | None:
    """None when safe, else the reason. Runs as the SSH user; never raises."""
    try:
        path = _resolve(runner, argv0)
        why = _unsafe_in(runner, path)
        if why is not None:
            return why
        canon = _run(runner, ["readlink", "-f", "--", path]).strip()
        if not canon.startswith("/"):
            raise _Cannot(f"readlink answered {canon!r}")
        if canon != path:
            return _unsafe_in(runner, canon)
        return None
    except _NotFound:
        return f"{argv0} not found on host"
    except _Cannot as e:
        return f"cannot check {argv0}: {e}"
