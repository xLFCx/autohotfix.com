<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0015 Prove a preview wrote nothing

Status: accepted · Area: C. Before and after a change

## Decision

Prove a preview wrote nothing. Any "plan" or dry-run step is checked by comparing the real files before and after; a preview that changed something is a failure.
