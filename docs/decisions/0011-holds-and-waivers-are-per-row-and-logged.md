<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0011 Holds and waivers are per row and logged

Status: accepted · Area: A. Choosing what to install

## Decision

Holds and waivers are per row and logged. Only an admin sets them, with who and why recorded; there are no global waivers.

(amended 2026-11-28 (plan 11), waiver flags: The waivers are `--allow-new`, `--allow-major` and `--waive-age` on `autohotfix lane`, each needing `--by` and `--reason`; the board will offer the same per row.)

(amended 2026-11-28 (plan 13): waivers stay CLI-only; the board shows their exact commands but offers no waiver action (0069 r1).)
