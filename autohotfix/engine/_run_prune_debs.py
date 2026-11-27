# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The appliance's apt rollback copies, pruned after the retention period (decision 0048
rule 6; called by `_run_prune.prune_host` on hosts with no open hold, no open needs-human and
no reboot need this run).

Ruling S: a copy is aged by its ctime (`-cmin`, when it was downloaded). `apt-get download`
sets the mtime to the mirror's Last-Modified, often months old, so `-mmin` would delete the
copy a pass fetched for a change that has not run yet."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from autohotfix.engine._run_prune_net import _exc
from autohotfix.target.runner import Runner

DEB_CACHE = "/var/cache/autohotfix/debs"
DEB_TREE = "rollback copies"


def deb_argv(retention_h: int) -> list[str]:
    return ["find", DEB_CACHE, "-maxdepth", "1", "-type", "f", "-name", "*.deb",
            "-cmin", f"+{retention_h * 60}", "-delete"]  # fmt: skip


def prune_debs(runner: Runner, retention_h: int) -> str | None:
    """Delete the rollback copies older than `retention_h`; None when done (or there is no
    cache directory), else why it did not complete."""
    try:
        there = runner.run(["test", "-d", DEB_CACHE], timeout=30.0)
        if there.timed_out or there.overflow or there.rc not in (0, 1):
            return f"test -d {DEB_CACHE} failed (rc {there.rc})"
        if there.rc == 1:
            return None  # no apt rollback copy was ever saved on this host
        res = runner.run(deb_argv(retention_h), timeout=120.0)
    except Exception as e:  # noqa: BLE001 - TargetUnreachable and friends: retried
        return _exc(e)
    if res.timed_out or res.overflow or res.rc != 0:
        tail = res.stderr.decode("utf-8", "replace").strip()[-200:]
        return f"find -delete failed (rc {res.rc}): {tail}"
    return None


@dataclass(frozen=True)
class PruneFns:
    """The prune functions `run` calls (`RunCtx.prune`); tests inject fakes."""

    debs: Callable[[Runner, int], str | None] = prune_debs
