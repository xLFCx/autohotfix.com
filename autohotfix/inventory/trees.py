# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Managed project trees and the units that import them (decision 0054 r1, r2, r3).

`find -print0` output is split on NUL; a path with a newline, or any byte outside printable
ASCII, is skipped and recorded (never guessed at). Host-supplied paths reach `stat` only as
separate argv elements after `--`.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

from autohotfix.inventory.probes import Section, fail, run_ok
from autohotfix.inventory.units import ServiceFacts
from autohotfix.target.runner import Runner, TargetUnreachable

ROOTS = ("/srv", "/opt", "/var/www", "/home")
FIND = [
    "find", "-H", *ROOTS, "-maxdepth", "6",
    "(", "-name", "node_modules", "-o", "-name", ".git", "-o", "-name", "site-packages", ")",
    "-prune", "-o",
    "(", "-type", "f", "(",
    "-name", "requirements.txt", "-o", "-name", "package.json", "-o", "-name", "package-lock.json",
    "-o", "(", "-name", "pyvenv.cfg", "(", "-path", "*/venv/pyvenv.cfg", "-o",
    "-path", "*/.venv/pyvenv.cfg", ")", ")", ")", ")",
    "-print0",
]  # fmt: skip
_STAT = ["stat", "-c", "%U", "--"]
_BATCH = 50
_OWNER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?")
_FIND_TIMEOUT = 120.0


@dataclass(frozen=True)
class FoundTree:
    path: str
    kind: str
    owner: str
    manifest: str
    managed: bool
    why: str


@dataclass(frozen=True)
class TreeList:
    trees: tuple[FoundTree, ...]
    skipped: tuple[str, ...] = ()


def _printable(raw: bytes) -> bool:
    return raw.startswith(b"/") and all(0x20 <= b < 0x7F for b in raw)


# GNU find quotes '...' in the C locale and \u2018...\u2019 in a UTF-8 one (LANG=C.UTF-8)
FIND_QUOTES = ("''", "\u2018\u2019")


def missing_lines(roots) -> set[str]:
    """Every form of GNU find's "a search root does not exist" line for ``roots``."""
    return {f"find: {q[0]}{r}{q[1]}: No such file or directory" for r in roots for q in FIND_QUOTES}


def _find_output(runner: Runner) -> tuple[bytes | None, str]:
    try:
        res = runner.run(FIND, timeout=_FIND_TIMEOUT)
    except TargetUnreachable:
        return None, "find: unreachable"
    if res.timed_out:
        return None, "find: timed out"
    if res.overflow:
        return None, "find: output larger than the cap"
    if res.rc == 0:
        return res.stdout, ""
    # rc 1 is acceptable only when every complaint is a search root that does not exist
    errs = [ln for ln in res.stderr.decode("utf-8", "replace").splitlines() if ln.strip()]
    missing = missing_lines(ROOTS)
    if res.rc == 1 and errs and all(ln in missing for ln in errs):
        return res.stdout, ""
    return None, f"find: rc {res.rc}" + (": " + errs[0][:80] if errs else "")


def _owners(runner: Runner, manifests: list[str]) -> tuple[list[str] | None, str]:
    out: list[str] = []
    for i in range(0, len(manifests), _BATCH):
        batch = manifests[i : i + _BATCH]
        res, why = run_ok(runner, [*_STAT, *batch], "stat")
        if res is None:
            return None, why
        lines = res.stdout.decode("utf-8", "replace").splitlines()
        if len(lines) != len(batch):
            return None, f"stat: {len(lines)} lines for {len(batch)} manifests"
        if not all(_OWNER_RE.fullmatch(ln) for ln in lines):
            return None, "stat: owner name is not a plain user name"
        out.extend(lines)
    return out, ""


def find(runner: Runner) -> Section:
    raw, why = _find_output(runner)
    if raw is None:
        return fail(why)
    files: set[str] = set()
    skipped: list[str] = []
    for item in raw.split(b"\0"):
        if not item:
            continue
        if not _printable(item):
            skipped.append(ascii(item)[:80])
            continue
        files.add(item.decode("ascii"))
    cands: list[tuple[str, str, str]] = []  # (dir, kind, manifest)
    notes: list[FoundTree] = []
    for f in sorted(files):
        d, base = posixpath.split(f)
        if base == "pyvenv.cfg":
            tree = posixpath.dirname(d)
            if f"{tree}/requirements.txt" in files:
                cands.append((tree, "pip", "requirements.txt"))
            else:
                msg = "not managed: no requirements.txt"
                notes.append(FoundTree(tree, "pip", "", "requirements.txt", False, msg))
        elif base == "package.json" and f"{d}/package-lock.json" in files:
            cands.append((d, "npm", "package.json"))
    cands.sort(key=lambda c: (c[0], c[1] != "pip"))
    owners, why = _owners(runner, [f"{d}/{m}" for d, _, m in cands]) if cands else ([], "")
    if owners is None:
        return fail(why)
    trees: list[FoundTree] = list(notes)
    taken: set[str] = set()
    for (d, kind, m), owner in zip(cands, owners, strict=True):
        if owner == "UNKNOWN":
            why = "not managed: owner uid has no user name"
            trees.append(FoundTree(d, kind, owner, m, False, why))
        elif owner == "root":
            trees.append(FoundTree(d, kind, owner, m, False, "not managed: root-owned tree"))
        elif d in taken:
            why = "not managed: also npm (one tree per path; the pip tree is kept)"
            if kind == "pip":
                why = "not managed: also pip (one tree per path)"
            trees.append(FoundTree(d, kind, owner, m, False, why))
        else:
            taken.add(d)
            trees.append(FoundTree(d, kind, owner, m, True, ""))
    ordered = tuple(sorted(trees, key=lambda t: (t.path, t.kind)))
    note = ""
    if skipped:
        note = f"skipped path(s) with a newline or non-printable-ASCII byte: {sorted(skipped)}"
    return Section(True, TreeList(ordered, tuple(skipped)), note)


_VENVS = ("venv", ".venv")


def _strip(value: str) -> str:
    """Drop systemd's ExecStart/WorkingDirectory prefixes (`-`, `@`, `!`, `+`, `:`, `!!`)."""
    return value.lstrip("-@!+:")


def importers(
    found: tuple[FoundTree, ...], services: tuple[ServiceFacts, ...]
) -> dict[str, tuple[str, ...]]:
    """Managed tree path -> sorted importing unit names (decision 0054 r3).

    pip: ExecStart argv[0] under `<tree>/venv/bin/` or `<tree>/.venv/bin/`. npm: the unit's
    WorkingDirectory is the tree or below it; with nested trees the deepest one wins.
    """
    managed = [t for t in found if t.managed]
    out: dict[str, set[str]] = {}
    for s in services:
        exe = posixpath.normpath(_strip(s.exec_argv[0])) if s.exec_argv else ""
        for t in managed:
            if t.kind == "pip" and any(exe.startswith(f"{t.path}/{v}/bin/") for v in _VENVS):
                out.setdefault(t.path, set()).add(s.name)
        if s.workdir:
            wd = posixpath.normpath(_strip(s.workdir))
            hits = [
                t.path for t in managed
                if t.kind == "npm" and (wd == t.path or wd.startswith(t.path + "/"))
            ]  # fmt: skip
            if hits:
                out.setdefault(max(hits, key=len), set()).add(s.name)
    return {p: tuple(sorted(names)) for p, names in sorted(out.items())}
