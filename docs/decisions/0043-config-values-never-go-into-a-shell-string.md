<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0043 Config values never go into a shell string

Status: accepted · Area: H. Self-protection

## Decision

Config values never go into a shell string. Every value is passed as a separate argument or quoted.
