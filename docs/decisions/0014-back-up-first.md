<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0014 Back up first

Status: accepted · Area: C. Before and after a change

## Decision

Back up first. Manifest and lock are backed up before any change, named `<file>.bak.<YYYYMMDD>-<tag>`. Docs warn that backups inside a web root must not be served.
