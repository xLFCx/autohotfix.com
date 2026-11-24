# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Shared id shapes: a host id is a config key AND a lock file name (decision 0032)."""

from __future__ import annotations

import re

# \Z, not $: `$` also matches before a trailing newline, so `.match("web1\n")` passed (M2).
HOST_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
