# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The CLI side of `autohotfix import` (decision 0053): its sink and its exit code.

The per-host loop is ``importer.batch.run_batch`` (shared with the board, decision 0073 r8).
This sink writes exactly the lines the CLI always wrote. ``_cli_import`` supplies the session
factory so that tests (and the one place that builds a real session) stay patchable there.
"""

from __future__ import annotations

import sys

from autohotfix.importer import ImportRefused
from autohotfix.importer.batch import BatchArgs, HostOutcome, run_batch


class CliSink:
    """Refusals and notes to stderr, one ``<id> <addr> imported (<where>)`` line per host."""

    def refused(self, addr: str, r: ImportRefused) -> None:
        kind = "did not run" if r.did_not_run else "refused"
        sys.stderr.write(f"{addr}: {kind} at step {r.step}: {r.why}\n")

    def imported(self, doc: dict, where: str) -> None:
        sys.stdout.write(f"{doc['id']} {doc['addr']} imported ({where})\n")

    def note(self, line: str) -> None:
        sys.stderr.write(f"{line}\n")


def exit_code(outcomes: list[HostOutcome]) -> int:
    """1 when any host failed after its key went in, else 2 when any was refused or did not
    run, else 0."""
    kinds = {o.kind for o in outcomes}
    return 1 if "failed" in kinds else 2 if kinds & {"refused", "did_not_run"} else 0


def loop(a, lr, store, cred, pairs, make_session) -> int:
    """``a`` is the parsed command line. A Ctrl-C propagates after the installed-but-unwritten
    hosts were reported (Minor 7a)."""
    args = BatchArgs(a.config_dir, a.keys_dir, a.known_hosts, a.tz, a.user, a.by)
    return exit_code(run_batch(args, lr, store, cred, pairs, make_session, CliSink()))
