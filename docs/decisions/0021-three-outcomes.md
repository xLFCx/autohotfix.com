<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0021 Three outcomes

Status: accepted · Area: C. Before and after a change

## Decision

Three outcomes. Passed, failed and did-not-run are reported separately; every run ends with an explicit "all checks ran" marker, and its absence means did-not-run.

(amended 2026-12-05, p27 G5 and its fix round 1) A local process's output is read with a bound on
both size and time. The local runner keeps at most 1 MiB per stream and the ssh runner its
`max_output`; more is overflow, a check that could not run. After a timeout the process is
killed and the call returns within about half a second more, even when a stray grandchild still
holds the pipes. After a normal exit, output is read for at most the time left of the call's
timeout (at least 0.5 s, at most 5 s). A stream still open at that point is overflow too, and is
closed by its reader thread once the stray exits, never by the caller.

(amended 2026-12-22, one dropped connection) A read-only command that probes a unit, the installed
packages or the stale libraries is sent once more, 2 s later, when its ssh connection dropped; a
health check keeps polling to its deadline. Only then could the check not run. A command that
writes is never sent again: it may have run. A timeout is not a dropped connection.
