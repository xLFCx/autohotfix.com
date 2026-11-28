<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0066 Waiving the age floor for one row

Status: accepted (op 2026-11-28) · Area: A. Choosing what to install

## Decision

a person may install a release younger than the floor for one hand-run change, with who and why recorded.

## Rules

1. `autohotfix lane pip|npm … --waive-age --by W --reason R` skips the 0002 floor for that run's row only. Without `--by` and `--reason` it is refused before any runner call or ledger row (0011).
2. It waives 0002 and nothing else. These still apply:
   - lookups (0004);
   - yanked and missing releases (0003);
   - downgrades, new packages, majors and nested majors (0005–0008);
   - range holds (0009).

   A release with no publish time is still did_not_run.
3. Every ledger row of the run records `waivers.waive_age: true`.
4. It is never stored, never global and never used by `run`.

## Tests

- A young release is applied with the waiver.
- Without who and why, it is refused with no runner call.
- A yanked release is still refused.
- `run` with a young fix still waits.
