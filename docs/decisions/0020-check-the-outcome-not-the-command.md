<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0020 Check the outcome, not the command

Status: accepted · Area: C. Before and after a change

## Decision

Check the outcome, not the command. Re-read the installed version after installing; a mismatch restores the manifest and lock and fails the row.

## Amendment 2026-12-22: npm packages for another platform

A lock file lists the optional builds of every platform; `npm ci` installs only those that fit the
host. A path may therefore be absent, after an install or a rollback, when the lock marks it
optional and it is reachable only through an optional package whose `os`, `cpu` or `libc` excludes
the host. A wrong version, or any other absent path, still fails.

## Amendment 2026-12-22: which npm dependency problem is new

After an install the row fails on a dependency problem that was not there before. `npm ls` puts
versions in the text of a problem, so an old problem that names the updated package used to read as
a new one and the update was rolled back every time. Problems are compared without versions: the
kind, the package, its path, and the package that requires it. A second package that rejects the new
version is a new problem. So is one more missing package of the same name and requirer. A problem
whose text or requirer cannot be read is compared as written.
