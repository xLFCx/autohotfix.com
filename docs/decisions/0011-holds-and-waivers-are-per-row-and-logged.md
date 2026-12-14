<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0011 Holds and waivers are per row and logged

Status: accepted · Area: A. Choosing what to install

## Decision

Holds and waivers are per row and logged. Only an admin sets them, with who and why recorded; there are no global waivers.

(amended 2026-11-28 (plan 11), waiver flags: The waivers are `--allow-new`, `--allow-major` and `--waive-age` on `autohotfix lane`, each needing `--by` and `--reason`; the board will offer the same per row.)

(amended 2026-11-28 (plan 13): waivers stay CLI-only; the board shows their exact commands but offers no waiver action (0069 r1).)

(amended 2026-12-07, decision 0082: one exception, approved by the op. After a rollback that proves a release bad, autohotfix itself holds that exact package version on every host and tree of its ecosystem (a bad release), logged in the ledger with `by: autohotfix`. It lifts by itself when a newer release is out, or when an admin releases it with who and why. Every other hold and waiver stays per row and set by an admin.)
