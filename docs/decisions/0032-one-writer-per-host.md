<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0032 One writer per host

Status: accepted · Area: E. Timing

## Decision

One writer per host. A per-host lock; a lock that can't be taken in time is did-not-run.
