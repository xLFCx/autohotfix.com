<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0082 A rolled-back release is held everywhere

Status: accepted (op 2026-12-07) · Area: D. Failure and rollback

## Decision

When autohotfix rolls back a change of exactly ONE package because the new version failed after a
good install, and the rollback proves the old version healthy again, that package and version is a
**bad release**. From then on autohotfix does not install that exact version on any host or tree
that has the package. A one-package change whose rollback is not proven (the host is held, 0026)
records its version as a bad release too. A change that moved several packages together records
nothing (op 2026-12-07, as the internal updater does). A bad release lifts by itself when a newer release is out, because the
rows then target another version, or when an admin releases it.

This amends decision 0011: a bad release is a hold that autohotfix sets by itself, fleet-wide, on
one exact version. Every other hold and waiver stays per row and set by an admin.

## Why

In production a telemetry library's new minor version changed a function so that it accepted only
one positional argument, and the web framework still passed three, so every API request failed.
The health check after the reload caught it and the change was rolled back (0022). What was still
done by hand: a person then held the same release on the other apps that use the package, so that
the next runs would not install it there too. The rollback is the evidence; the hold should follow
from it at once, before the next host's turn in the same run.

## Rules

1. **When it is recorded.** Only after a change that failed and sent its install:
   - the install passed its own checks, something after it failed (a pickup, a health check, a web
     reload, a shipped unit), and the rollback is proven (`rollback: ok`): cause `rolled_back`;
   - the rollback is not proven (`rollback: failed`, the host is held, 0026), unless the package
     rollback itself proved the old versions back, so that the failure remains on the old versions:
     cause `rollback_failed`. The cause of the failure is not known; holding one exact version
     elsewhere is cheap.
   - Nothing is recorded for a change that passed or did not run, sent no install, whose install
     failed by itself (a download, a lock, a dpkg error, a broken range may be the host or the
     network), or whose failure remains on the old versions.
   - **Exactly one package.** Only a change whose real change set is one package records: one
     package==version it installed (a package it added counts; an entry left at the same version
     does not). A change that moved several packages together records NOTHING: a pip or npm lane
     with co-movers or a dependency it pulled in or added, or an apt change set of several
     packages. Which package broke it is unknown, and holding every one of them on every host would
     stop innocent releases. Its needs-human row ends with
     `; N packages moved together, so no single release is marked bad (which one broke it is
     unknown; hold the culprit with a package hold if it is known) (decision 0082)`
     instead, and its change row carries `bad_releases_skipped: N`. If the culprit is known, a
     person holds it with a package hold (0081 r4).
2. **What is recorded.** One `bad_release_set` ledger row for the one package and version, with
   host_id the host that rolled back and `kind` (pip, npm or apt), `package` (normalized like a
   package hold: PEP 503 for pip, lowercase for npm and apt), `version`, `old`, `tree` (`apt` for
   apt), `tag`, `cause`, `by: autohotfix` and a `reason`. The row is written after the hold row
   (0026) and before the change row, which lists it in `bad_releases`. The run then reads the bad releases again, so no
   later change of the same run installs one. A record or a re-read that fails stops every later
   change of the run (0021).
3. **Effect.** Exactly `<package>==<version>` of the same ecosystem, on every host and tree, from the
   moment it is recorded:
   - a row whose target is that version is `held_upstream` (0081 r2) with the why
     `bad release: <package> <version> was rolled back on <host> <tree> at <YYYY-MM-DD HH:MM> UTC`
     (for cause `rollback_failed`: `... failed on <host> <tree> at <time> and its rollback was not
     proven`). It is never installed, never `needs_you`, never `did_not_run`;
   - a change that would install it with another package is `held_upstream` with the package hold's
     words, `would pull in held package <name> (bad release: …)`, at the plan and again before any
     write (0081 r4);
   - a vulnerability fix whose smallest fix is that version is `held_upstream` and keeps its ids, so
     the `vuln_unfixed` alert still fires (0081 r5);
   - apt: a candidate whose new version is a bad release is excluded like an apt package hold (the
     plan runs again with it excluded), so no change set contains it. In watch mode it has no effect
     (0080 r3).
   - The host and tree that rolled back keep their needs-human row (0023), which now ends with
     `; <package>==<version> now held on every other host as a bad release (decision 0082)`.
   - A hand `autohotfix lane` refuses exactly that version whatever its waivers; it records a bad
     release after its own rollback as `run` does. A bad release never blocks a revert or a rollback.
4. **How it lifts.** By itself when a newer release is picked (another version is not held). By an
   admin: `autohotfix bad-release release --kind --package --version --by --reason`, or the board's
   **Release bad release** form on its Held upstream row, writing `bad_release_release` (kind,
   package, version, by, reason; host_id None). `bad-release list` prints the open ones. A new
   rollback of the same version records it again.
5. **No expiry.** A bad release matches one exact version only, so it cannot hide a later fix; it
   needs no end date, unlike a package hold (0081 r4).
6. **Reading it.** A row of the wrong shape is "cannot tell", never "none": the run, `reboot` and a
   hand `lane` do not run (`cannot read bad releases`), and the board's Held upstream section says
   cannot tell and offers no Hold or Release form (0021).
7. **On the board.** Each open bad release is its own group in Held upstream, after package holds
   and before pins, with the rows it holds; Clears reads
   `by itself when a newer release is out, or Release`. Home lists every open one; a host page
   lists those that hold a row of the host, or that the host rolled back. No new alert: the
   failing host's needs-human result already alerts.

## Non-goals

- Holding a version that is already installed somewhere: it is not an install.
- Undoing an install of the same version that finished before the rollback.
- Judging a release from anything but a rollback (advisories, changelogs, other fleets).

## Anti-goals

- Holding a release because of a network or host failure: an install that failed by itself is
  never evidence.
- Holding a range or a package: only one exact version is ever held.
- A bad release that silences a vulnerability warning.

## Alternatives

- Keep it a manual step (a package hold on each tree). Rejected: it is the step the incident showed
  to be slow, and the next host could install the release in the same run.
- Hold the package on the other trees for a fixed time. Rejected: it would also hold a fixed newer
  release; one exact version is enough.

## Tests

- r1: a proven rollback after a passed install records `rolled_back`; a failed rollback records
  `rollback_failed`; a failure on the old version, an install that failed by itself, a change that
  sent no install or passed records nothing.
- r1: a change of several packages (pip/npm co-movers or a pulled-in dependency, an apt set
  of two) records nothing and its row says the packages moved together; an entry left at
  the same version does not count as a moved package.
- r3: another host's row for that version is `held_upstream` in the same run and later runs; a
  newer version is not; a candidate that pulls it in is held; npm and pip are separate; apt excludes
  it and installs a newer candidate.
- r4: an admin release lifts it, from the CLI and the board, logged.
- r6: a malformed row stops the run, `lane`, the CLI list and release, and the board section.
