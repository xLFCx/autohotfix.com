<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0022 Roll back on any failure after install:

Status: accepted · Area: D. Failure and rollback

## Decision

Roll back on any failure after install:. old version, old manifests, the same pickup on the old code, then verify again.

(amended 2026-12-05, launch review r3) The apt path verifies again too: after a proven package
rollback (0046 r4), the units the change verified are checked again on the old packages; a
failure or a check that could not run holds the host (0026).

(amended 2026-12-22, the start limit) A new version that crash-loops can reach systemd's start
limit, and systemd then refuses the start of the old code as well. Before the rollback restarts
or drains a unit it sends `systemctl reset-failed -- <unit>` once, best effort: the step is
recorded, and the restart and its verify decide.
