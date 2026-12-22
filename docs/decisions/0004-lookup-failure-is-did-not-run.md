<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0004 Lookup failure is did-not-run

Status: accepted · Area: A. Choosing what to install

## Decision

Lookup failure is did-not-run. If the registry can't be reached, the update does not happen and is reported as did-not-run, never as passed.

## Amendment 2026-12-22: one download per run

`run` keeps what it read about a package until the run ends, so a package that is in several trees,
or on many lock paths, is downloaded once per run. The memory is never written to disk and a failed
lookup is never kept: the next one asks again. A change starts with an empty memory, so its own
checks judge what the registry says when the change starts, not when the run was planned.

Registry answers may be gzip-compressed. The size cap holds for the bytes received and for the
decompressed document. A damaged or cut-short body, or any other encoding, is a failed lookup.
