<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0046 An apt rollback proves the package state, not everything a package script did

Status: accepted (op 2026-11-25) · Area: D. Failure and rollback

## Decision

An apt rollback counts as proven when, after it, every package in the change is back at its old
version, the whole installed package list equals the list taken before the change, and
`dpkg --audit` is clean. That is all it proves. Changes a package's maintainer scripts made outside
dpkg's own records (a file the package does not own, a user, a service enabled or disabled) are not
checked and are not undone.

The exit code of a `dpkg --configure -a` step is evidence, recorded as a step, not the verdict. The
rollback runs `dpkg --configure -a` before reinstalling only when the apply may have been interrupted
(the install was sent and no exit code came back). After reinstalling, it runs it once more only if
`dpkg --audit` is not clean.

## Why

A new version whose postinst fails leaves the package half-configured. Re-running configuration
re-runs that same failing script, so its exit code says nothing about whether the rollback worked.
Treating it as the verdict held hosts whose rollback had in fact restored every package (seen in
the lab). Installing the saved old packages replaces the half-configured ones without re-running
the broken script. Downgrading still runs the new version's prerm; that, and anything a script
changed outside dpkg, is the limit of a package-based rollback.

## Rules

1. Proven = old versions back + whole package list equal + clean audit. Any of the three that cannot
   be read means "not proven" and the host is held (0021, 0026).
2. `configure -a` before the reinstall only after a possibly interrupted apply; after it only on a
   dirty audit. Its result is recorded, never decisive on its own.
3. The rollback result says plainly that script side effects outside dpkg are not verified.
4. (amended 2026-12-05, launch review r3) A proven package state is necessary, not sufficient, for
   the change's rollback to be `ok`. After it, every unit the change verified (a risky window
   change's shipped units, 0019) is verified again on the old packages, as on the pip/npm path
   (0022): a unit active before must be active again, a configured unit with its listeners and
   health. A failure, or a check that could not run, makes the rollback `failed` and holds the
   host (0026). An unproven package state is never probed again: it holds the host as before.

## Tests

- A postinst failure followed by a clean reinstall is a proven rollback; the failing postinst does
  not run again.
- An interrupted apply (no exit code) runs `configure -a` first.
- A dirty audit, a wrong version or a changed package anywhere is "not proven", whatever configure
  returned.
- (r4) A proven package rollback with a unit still down, or a re-verify that could not run, holds
  the host; a unit back up does not.
