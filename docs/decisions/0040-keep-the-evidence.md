<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0040 Keep the evidence

Status: accepted · Area: G. Alerts and visibility

## Decision

Keep the evidence. The full output of each deploy and rollback is kept and linked from its row.

(amended 2026-12-05, op: "fix the ledger growth", launch review B6: the state DB's ledger is append-only, enforced by triggers, with one exception. `run_summary` rows, which `run` writes every 15 minutes with every row of every host, are the only kind that may be deleted: each run keeps the newest 672 (`RUN_SUMMARY_KEEP`, 7 days) and deletes older ones in the same transaction (migration 0008). No row of any kind can be updated or replaced, and every other kind, the change, rollback, hold, control and alert rows included, is never deleted. Readers ask the ledger by kind, so none decodes summaries it does not show.)

(amended 2026-12-05, p27 G5: the delete runs in transactions of at most 1000 rows, the first one
with the new summary and each further one on its own, so the first prune after an upgrade never
holds one huge transaction; a prune that removed at least 1000 rows is followed by one `VACUUM`,
which returns the space and whose failure (busy, no room) changes nothing else. The steady prune
removes one row per run and never vacuums.)

(amended 2026-12-05, p27 G5 fix round 1: the further chunks are best effort like the `VACUUM`:
the summary is committed with the first chunk, so a database error in a later one (locked, for
example) stops the prune for this run and is never raised; the next run goes on. The `VACUUM`
holds the database's write lock for as long as it runs, which grows with the database. It runs
once, after the first prune of an upgraded backlog, at the end of an engine pass (under the
engine lock). A board write that meets it waits its 2 s busy timeout and then says "cannot tell:
the state database is busy; try again", writing nothing; readers are not blocked (WAL). That is
accepted rather than skipping the `VACUUM` on a large database, which is exactly the one that
needs the space back.)

(amended 2026-12-22: the readers of holds, needs-human results, the breaker and the applied
changes name the kinds they read, `change_*` included, and no longer ask for "everything but the
summaries". The rows the apt lane appends on every plan are never deleted, so a reader that
decoded them made every page and every run slower with age. Nothing else changes: no row is
deleted that was kept before.)
