# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Text that is safe to print: no invisible or direction-changing characters."""

from __future__ import annotations

import unicodedata

_BAD = frozenset({"Cc", "Cf", "Zl", "Zp", "Co"})


def safe(s: str) -> str:
    """Every character of category Cc, Cf, Zl, Zp or Co becomes ``\\uXXXX`` (``\\UXXXXXXXX``
    above the BMP). Everything else is unchanged."""
    out = []
    for ch in s:
        if unicodedata.category(ch) in _BAD:
            n = ord(ch)
            out.append(f"\\u{n:04x}" if n <= 0xFFFF else f"\\U{n:08x}")
        else:
            out.append(ch)
    return "".join(out)
