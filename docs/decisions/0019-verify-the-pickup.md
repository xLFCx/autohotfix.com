<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0019 Verify the pickup

Status: accepted · Area: C. Before and after a change

## Decision

Verify the pickup. Unit active, a new process when a restart was intended, listeners up, every health URL returns its expected status.

(amended 2026-12-22, listeners without a process) `ss` shows no process for a socket the kernel
owns (NFS, iSCSI, SMB), even to root. When a listener has none, the probe reads `id -u`: as root
such a socket belongs to no unit and the listeners are known. Otherwise the owners are unknown,
and a change whose verify needs the unit's listeners is refused before any write (did_not_run),
unless the unit has `ports: []`.
