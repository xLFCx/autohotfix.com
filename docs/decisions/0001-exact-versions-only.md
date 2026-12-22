<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0001 Exact versions only

Status: accepted · Area: A. Choosing what to install

## Decision

Exact versions only. Install the exact version that was evaluated, never "latest at run time". *Why:* the thing that runs must be the thing that was checked.

## Amendment 2026-12-22: a pip target must support the tree's Python

A release whose every file excludes the venv's Python (`Requires-Python`) is not a candidate: not
as the target, not as a fix for a vulnerability and not as a reported major. Without this the newest
release was picked, pip refused it, and an older release that the tree could install was never
tried. The specifier is read as pip reads it, and one that cannot be parsed excludes nothing. If the
venv's Python version cannot be read, the row is did_not_run.

## Amendment 2026-12-22: npm resolves a range as of the target

A `^` or `~` spec keeps its prefix, and npm resolves it to the newest release in range. That could
be a release younger than the target, and the row was then refused for as long as such a release
existed. For these specs the write-free resolve runs with `--before`, 1 ms after the target was
published; `npm ci` then installs that lock. Packages the lock already holds stay as they are. The
publish time is read before npm runs, and a failed read is did_not_run. It is the only lookup before
the lock is judged: a changed entry that decision 0002 refuses is still never looked up. If npm fails with the date
(a package the target needs can be published just after it), it resolves once more without it. Either
result is judged by the same checks as before, so a lock with any other version is still refused. A
release that is newer in version but was published before the target still takes its place, and that
row is refused.
