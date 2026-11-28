<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0002 Release-age floor

Status: accepted · Area: A. Choosing what to install

## Decision

Release-age floor. A release must be at least 24 h old (configurable, minimum 1 h) before it is installed; the floor applies to every package the install resolves, including dependencies. *Test:* a 3-hour-old release waits and the row shows when it becomes eligible.

(amended 2026-11-28 (plan 11), waiver: A person may waive it for one hand-run change (decision 0066).)
