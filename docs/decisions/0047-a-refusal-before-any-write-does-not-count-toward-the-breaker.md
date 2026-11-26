<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0047 A refusal before any write does not count toward the breaker

Status: accepted (op 2026-11-25) · Area: D. Failure and rollback

## Decision

A change refused before anything was sent to the host (a restart whose precheck refuses, 0016)
still ends as a failed change row and a needs-human result. The breaker (0025) does not count
it. Anything that fails after a write was sent still counts, as before.

## Why

The breaker stops all automatic writes because repeated failures of writes suggest something is
wrong with what the appliance is doing. A precheck refusal is the safety check working: nothing
was restarted and nothing changed. Counting two of them would trip the breaker and stop every
host's updates over an app whose own import check failed, with no write anywhere to blame.

## Rules

1. The change row carries the marker `refused_before_write: true` only when the change proves it
   sent nothing (the precheck ran and refused; the restart was never sent). The breaker reads that
   marker, never the text of a reason.
2. A row with the marker that also says an install or a write was sent counts.
3. The result is still needs-human and stays open until acknowledged (0023).

## Tests

- Two precheck refusals within 24 h: the breaker is not tripped; both are listed as needs-human.
- One precheck refusal and one failure after a write: not tripped (only one counts).
- Two failures after a write: tripped, as before.
