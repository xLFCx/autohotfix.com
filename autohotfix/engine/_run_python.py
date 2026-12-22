# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The releases a pip tree's Python can install (decision 0001, amended 2026-12-22).

The venv's Python version is read once per tree and pass, and only when a release newer than the
installed one says which Pythons it supports. A read that failed raises for every package that needs
it: the caller reports did_not_run (0021), never "nothing newer".
"""

from __future__ import annotations

from autohotfix.lanes.protocol import InventoryFailed
from autohotfix.versions.python_requires import admits


def installable(lane, runner, tree, installed: str, releases, pythons: dict) -> tuple:
    """``releases`` without those whose every file excludes the tree's Python. ``pythons``
    keeps the version (or the failure) per tree path."""
    if not any(_asks(lane, installed, r) for r in releases):
        return tuple(releases)
    if tree.path not in pythons:
        try:
            pythons[tree.path] = lane.python_version(runner, tree)
        except InventoryFailed as e:
            pythons[tree.path] = e
    python = pythons[tree.path]
    if isinstance(python, InventoryFailed):
        raise InventoryFailed(f"cannot read the venv's Python version: {python.reason}")
    return tuple(
        r for r in releases
        if not r.requires_python or any(admits(s, python) for s in r.requires_python)
    )  # fmt: skip


def _asks(lane, installed: str, release) -> bool:
    if not any(release.requires_python):
        return False
    try:
        return lane.scheme.parse(release.version) > lane.scheme.parse(installed)
    except (ValueError, TypeError):
        return False  # never a candidate
