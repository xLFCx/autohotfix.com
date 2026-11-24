# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm lane reads used by the preview: the owner's home, the fingerprint of the real files
(decision 0015) and the temp dir. None of them writes to the tree.

`rm_tmp` is best effort: it records a step and never changes an outcome or a verdict.
"""

from __future__ import annotations

import json
import posixpath
import re

from autohotfix.lanes._common import _exc, _Lane, _short, _Stop
from autohotfix.lanes._snippets import NODE_FINGERPRINT_SNIPPET
from autohotfix.lanes.npm._consts import _T_NODE, HIDDEN_LOCK, LOCK
from autohotfix.lanes.result import Step
from autohotfix.target.runner import Result

_TMP_RE = re.compile(r"^/tmp/tmp\.[A-Za-z0-9]{6,}$")
_SHA_RE = re.compile(r"[0-9a-f]{64}")
_NO_HOME = "owner has no usable home for npm"

Fingerprint = tuple[str | None, str | None, str | None]  # package.json, lock, hidden lock


def lock_path(lane: _Lane) -> str:
    return posixpath.join(lane.tree.path, LOCK)


def package_name(path: str) -> str:
    """The last segment of a lock path (`node_modules/a/node_modules/@s/b` -> `@s/b`)."""
    return path.rsplit("node_modules/", 1)[-1]


def owner_home(lane: _Lane) -> str:
    """The owner's home (getent passwd field 6, as the SSH user): npm runs with it."""
    res = lane.call("home", ["getent", "passwd", "--", lane.tree.owner], owner=False)
    if res is None:
        raise _Stop("did_not_run")
    if res.rc != 0:
        lane.miss("home", f"getent exited {res.rc}: {_short(res.stderr)}")
        raise _Stop("did_not_run")
    first = res.stdout.decode("utf-8", "replace").split("\n", 1)[0]
    fields = first.split(":")
    home = fields[5] if len(fields) >= 7 and fields[0] == lane.tree.owner else ""
    if not home.startswith("/"):
        lane.miss("home", _NO_HOME)
        raise _Stop("did_not_run")
    lane.step("home", True, home)
    return home


def fingerprint(lane: _Lane, name: str, home: str) -> Fingerprint | None:
    files = [lane.man, lock_path(lane), posixpath.join(lane.tree.path, HIDDEN_LOCK)]
    argv = ["node", "-e", NODE_FINGERPRINT_SNIPPET, *files]
    res = lane.call(name, argv, timeout=_T_NODE, home=home)
    if res is None:
        return None
    if res.rc != 0:
        lane.miss(name, f"fingerprint exited {res.rc}: {_short(res.stderr)}")
        return None
    try:
        got = json.loads(res.stdout)
    except ValueError:
        got = None
    if (
        not isinstance(got, list)
        or len(got) != 3
        or not all(x is None or (isinstance(x, str) and _SHA_RE.fullmatch(x)) for x in got)
    ):
        lane.miss(name, "fingerprint unreadable")
        return None
    return (got[0], got[1], got[2])


def ran(lane: _Lane, name: str, res: Result | None, what: str) -> Result:
    """Raise _Stop unless `res` is a Result with rc 0 (a failed call is already recorded)."""
    if res is None:
        raise _Stop("did_not_run")
    if res.rc != 0:
        lane.miss(name, f"{what} exited {res.rc}: {_short(res.stderr)}")
        raise _Stop("did_not_run")
    return res


def read(lane: _Lane, name: str, path: str) -> bytes:
    got = lane.read(name, path)
    if got is None:
        raise _Stop("did_not_run")
    return got


def mktemp(lane: _Lane) -> str:
    res = ran(lane, "mktemp", lane.call("mktemp", ["mktemp", "-d"]), "mktemp")
    tmp = res.stdout.decode("utf-8", "replace").strip()
    if not _TMP_RE.fullmatch(tmp):
        lane.miss("mktemp", f"unexpected mktemp output {tmp[:80]!r}")
        raise _Stop("did_not_run")
    lane.step("mktemp", True, tmp)
    return tmp


def rm_tmp(lane: _Lane, tmp: str) -> None:
    """Best effort: recorded, never changes the outcome, the verdict or all_checks_ran."""
    try:
        res = lane.r.run(["rm", "-rf", "--", tmp], as_user=lane.tree.owner, timeout=60.0)
        good = not res.timed_out and not res.overflow and res.rc == 0
        detail = "removed" if good else f"temp dir may be left behind: {tmp} (rc {res.rc})"
    except Exception as e:  # noqa: BLE001 - best effort: only recorded
        good, detail = False, f"temp dir may be left behind: {tmp}: {_exc(e)}"
    lane.steps.append(Step("temp_cleanup", good, detail))
