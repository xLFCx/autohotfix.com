<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0083 Packages are downloaded before a change starts

Status: accepted · Area: F. OS packages

## Decision

An apt change first downloads its exact package set with `apt-get install --download-only`. The
change starts only when every package has arrived. A download that fails is `did_not_run` (0021):
nothing was installed, nothing is rolled back, and the next run tries again.

## Why

`apt-get install` downloads and installs in one command. When a mirror did not answer, the result
was a failed install: a rollback with nothing to undo and a needs-human row on a host that nobody
had touched. A slow network is not a bad update.

## Rules

1. **Order.** Gate, installed versions, download, package snapshot, closure check, then the change
   start (safety net included) and the install. The closure check stays right before the first
   write, and a failed download takes no safety net.
2. **Tries.** A fetch error is tried again, up to 3 tries with 5 seconds between them, all within
   one 30 minute limit. Each try keeps what already arrived. No other error is tried again.
3. **Outcome.** Every download that does not finish is `did_not_run` with nothing sent: a fetch
   error, a held lock, a time limit, a lost connection, a full disk or a broken dpkg. The step says
   `nothing installed` and apt's own error.
4. **Alerts.** No new alert: a host that did not run in two runs in a row already alerts (0061).
5. **Everything after the start is unchanged.** A failed install or a failed check afterwards is
   still `failed`, rolled back (0028) and halts the host's later OS changes.

This covers the reboot packages (0049) too: they use the same apply.
