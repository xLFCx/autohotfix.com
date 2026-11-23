<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0004 Lookup failure is did-not-run

Status: accepted · Area: A. Choosing what to install

## Decision

Lookup failure is did-not-run. If the registry can't be reached, the update does not happen and is reported as did-not-run, never as passed.
