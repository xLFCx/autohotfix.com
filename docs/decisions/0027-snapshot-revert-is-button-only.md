<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0027 Snapshot revert is button-only

Status: accepted · Area: D. Failure and rollback

## Decision

Snapshot revert is button-only. and states what data would be lost.

(amended 2026-12-05, launch review B8: the button is on the host's board page, for each snapshot `revert show` accepts. The page states what is lost (everything written on the host since the snapshot). The person types the snapshot name to confirm, and chooses whether the host does not answer over SSH. The button runs `revert apply`'s own functions (`_cli_revert._show`, then `_locked`): the same selection, guest re-proof, host lock and hold written first. The rows add `via: board`. It needs the board's serve flags (it uses the board's keys) and runs in the background; the outcome replaces the page's message.)
