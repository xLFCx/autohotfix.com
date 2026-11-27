<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0031 Reboots one group at a time,

Status: accepted · Area: E. Timing

## Decision

Reboots one group at a time,. only on hosts allowed to reboot, verified afterwards (kernel, units, listeners, health).

## Rule added: claim, then check (amended 2026-11-27, op)

After a reboot turn records its `change_started`, it re-checks its group. If any other member has
an open hold that started before or concurrently, the turn refuses with WriteRefused, before any
write to the guest ("group G busy: H"). Both racing turns may refuse; neither reboots.
