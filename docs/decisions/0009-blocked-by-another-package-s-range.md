<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0009 Blocked by another package's range

Status: accepted · Area: A. Choosing what to install

## Decision

Blocked by another package's range. If an installed package's version range excludes the target, the row is held as "blocked by \<package>'s requirement" and clears by itself once that changes.

(amended 2026-12-06, 0081 r2: such a row has the status `held_upstream`, not `refused`, and leaves Needs you for the Held upstream section; its why is unchanged.)
