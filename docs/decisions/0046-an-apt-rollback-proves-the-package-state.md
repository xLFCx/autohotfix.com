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

## Tests

- A postinst failure followed by a clean reinstall is a proven rollback; the failing postinst does
  not run again.
- An interrupted apply (no exit code) runs `configure -a` first.
- A dirty audit, a wrong version or a changed package anywhere is "not proven", whatever configure
  returned.
