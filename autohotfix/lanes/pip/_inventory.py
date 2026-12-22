# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip lane: the packages the manifest names directly, with the venv's installed versions.

Read-only, as the tree owner (0012): the same venv probe and fingerprint the preview uses,
and `cat` of the manifest. Any read that could not complete is InventoryFailed (0021).
"""

from __future__ import annotations

import re

from autohotfix.config.model import Tree
from autohotfix.lanes._common import _exc, _Lane, _short, _Stop
from autohotfix.lanes._pipparse import _REQ_RE, _logical_lines
from autohotfix.lanes._snippets import PYTHON_VERSION_SNIPPET
from autohotfix.lanes.pins import first_include_line
from autohotfix.lanes.pip._preview import _venv, fingerprint
from autohotfix.lanes.protocol import Installed, InventoryFailed
from autohotfix.target.runner import Runner
from autohotfix.versions import normalize_name
from autohotfix.versions.python_requires import PYTHON_RE

_OPTION = re.compile(
    r"(?:-i|--index-url|--extra-index-url|-f|--find-links|--no-binary|--only-binary"
    r"|--prefer-binary|--trusted-host|--use-feature)(?:[=\s]\s*\S.*)?"
    r"|(?:--pre|--require-hashes)"
)
_AFTER_NAME = re.compile(r"(?:$|[=<>!~;@#])")


def manifest_names(text: str) -> set[str]:
    """Normalised names the manifest lists. An include line, or a line that is not a plain
    requirement, raises InventoryFailed (a name that cannot be read is never skipped)."""
    include = first_include_line(text.removeprefix("\ufeff"))
    if include is not None:
        raise InventoryFailed(f"manifest includes another file: {include}")
    names: set[str] = set()
    for line in _logical_lines(text.removeprefix("\ufeff")):
        body = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
        if not body:
            continue  # blank or comment-only
        if body.startswith("-"):
            if _OPTION.fullmatch(body) is None:
                raise InventoryFailed(f"manifest line not understood: {body[:80]}")
            continue  # a known option line that names no package
        m = _REQ_RE.fullmatch(body)
        if m is None or _AFTER_NAME.match(m[2]) is None:
            raise InventoryFailed(f"manifest line not understood: {body[:80]}")
        names.add(normalize_name(m[1]))
    return names


def _read(runner: Runner, tree: Tree) -> tuple[dict[str, str], set[str]]:
    """(venv versions by normalised name, manifest names): the owner check, the venv probe,
    the fingerprint and the manifest read both listings share."""
    lane = _Lane(runner, tree)
    try:
        if not lane.owner_ok():
            raise _Stop("did_not_run")
        py = _venv(lane)
        fp = fingerprint(lane, "inventory_fingerprint", py)
        raw = lane.read("inventory_manifest", lane.man) if fp is not None else None
        if fp is None or raw is None:
            raise _Stop("did_not_run")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise InventoryFailed("manifest is not UTF-8") from None
        return fp.versions(), manifest_names(text)
    except _Stop:
        why = next((s.detail for s in lane.steps if not s.ok), "a read did not run")
        raise InventoryFailed(why) from None
    except InventoryFailed:
        raise
    except Exception as e:
        raise InventoryFailed(f"unexpected error: {_exc(e)}") from e


def direct_installed(runner: Runner, tree: Tree) -> dict[str, str]:
    installed, names = _read(runner, tree)
    return {n: installed[n] for n in sorted(names) if n in installed}


def installed_all(runner: Runner, tree: Tree) -> tuple[Installed, ...]:
    """Every package in the venv (decision 0064 rule 1); `direct` = the manifest names it."""
    installed, names = _read(runner, tree)
    return tuple(Installed(n, installed[n], "", n in names) for n in sorted(installed))


def python_version(runner: Runner, tree: Tree) -> str:
    """The venv's Python as X.Y.Z, read as the owner (0012)."""
    lane = _Lane(runner, tree)
    try:
        if not lane.owner_ok():
            raise _Stop("did_not_run")
        argv = [_venv(lane), "-I", "-B", "-c", PYTHON_VERSION_SNIPPET]
        res = lane.call("python_version", argv)
        if res is None:
            raise _Stop("did_not_run")
        got = res.stdout.decode("utf-8", "replace").strip()
        if res.rc != 0 or PYTHON_RE.fullmatch(got) is None:
            why = _short(res.stderr) if res.rc != 0 else f"unexpected output {got[:80]!r}"
            raise InventoryFailed(f"python exited {res.rc}: {why}")
        return got
    except _Stop:
        why = next((s.detail for s in lane.steps if not s.ok), "a read did not run")
        raise InventoryFailed(why) from None
    except InventoryFailed:
        raise
    except Exception as e:
        raise InventoryFailed(f"unexpected error: {_exc(e)}") from e
