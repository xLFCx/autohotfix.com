<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0001 Exact versions only

Status: accepted · Area: A. Choosing what to install

## Decision

Exact versions only. Install the exact version that was evaluated, never "latest at run time". *Why:* the thing that runs must be the thing that was checked.

## Amendment 2026-12-22: a pip target must support the tree's Python

A release whose every file excludes the venv's Python (`Requires-Python`) is not a candidate: not
as the target, not as a fix for a vulnerability and not as a reported major. Without this the newest
release was picked, pip refused it, and an older release that the tree could install was never
tried. The specifier is read as pip reads it, and one that cannot be parsed excludes nothing. If the
venv's Python version cannot be read, the row is did_not_run.
