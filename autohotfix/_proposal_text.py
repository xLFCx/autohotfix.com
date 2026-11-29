# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A proposal's value as one line of text, shared by `proposals list` and the board (0070)."""

from __future__ import annotations

import json

from autohotfix._text import safe

VALUE_MAX = 200


def line(value) -> str:
    """The value as one line of JSON, uncut."""
    return safe(json.dumps(value, sort_keys=True, ensure_ascii=False))


def cut(text: str) -> str:
    """`text` cut at VALUE_MAX characters with "…" (the board redacts before it cuts, 0070)."""
    return text if len(text) <= VALUE_MAX else text[: VALUE_MAX - 1] + "\u2026"
