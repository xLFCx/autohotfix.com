# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Keep requirements.txt pins in step with an install (decision 0010).

Pure text -> text. Only the version token of an exact `==` pin is replaced; every other byte
(name casing, extras, spacing, markers, comments, line endings, BOM) is preserved.
"""

import re
from collections.abc import Mapping

from autohotfix.versions.pep440 import Version, normalize_name


class PinSyncRefused(Exception):
    """A pin for a managed package cannot be edited safely (hashes or line continuation)."""


_PIN_RE = re.compile(
    r"(?P<head>\s*(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\s*\[[^\]]*\])?\s*==(?!=)\s*)"
    r"(?P<ver>[^\s;#,\\]+)"
    r"(?P<rest>.*)",
    re.DOTALL,
)
# Loose pre-match: the line names a package followed by `==` (not `===`) or by a continuation.
_NAMES_PIN_RE = re.compile(
    r"\s*(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\s*\[[^\]]*\])?\s*(?:==(?!=)|\\\Z)"
)
# What may follow the version token: nothing, a marker, or a whitespace-led comment.
_REST_OK = re.compile(r"\s*(;.*|)\Z|\s+#.*\Z", re.DOTALL)
_LINES = re.compile(r"[^\n]*\n|[^\n]+")


def _split_eol(line: str) -> tuple[str, str]:
    if line.endswith("\r\n"):
        return line[:-2], "\r\n"
    if line.endswith("\n"):
        return line[:-1], "\n"
    return line, ""


def _continues(content: str) -> bool:
    return content.endswith("\\") and not content.lstrip().startswith("#")


def sync_requirements(text: str, new_versions: Mapping[str, str]) -> tuple[str, list[str]]:
    """Return (new text, sorted normalised names whose pin actually changed)."""
    wanted: dict[str, str] = {}
    for key, value in new_versions.items():
        norm = normalize_name(key)
        Version.parse(value)
        if norm in wanted and wanted[norm] != value:
            raise ValueError(f"conflicting versions for {norm}")
        wanted[norm] = value

    out: list[str] = []
    changed: set[str] = set()
    lines = _LINES.findall(text)
    i = 0
    while i < len(lines):
        first = lines[i]
        content, _ = _split_eol(first)
        # Gather the logical line (physical lines joined by trailing backslashes).
        j = i
        while _continues(_split_eol(lines[j])[0]) and j + 1 < len(lines):
            j += 1
        continued = _continues(content)
        logical = "".join(lines[i : j + 1])
        bom = "﻿" if i == 0 and content.startswith("﻿") else ""
        body = content[len(bom) :]
        loose = _NAMES_PIN_RE.match(body)
        if loose is not None and normalize_name(loose["name"]) in wanted:
            norm = normalize_name(loose["name"])
            m = _PIN_RE.fullmatch(body)
            if (
                continued
                or "--hash" in logical
                or m is None
                or not _REST_OK.fullmatch(m["rest"])
                or m["ver"].endswith("*")
            ):
                raise PinSyncRefused(f"{norm}: cannot safely edit pin line {i + 1}: {content}")
            if m["ver"] != wanted[norm]:
                changed.add(norm)
                eol = first[len(content) :]
                first = bom + m["head"] + wanted[norm] + m["rest"] + eol
        out.append(first)
        out.extend(lines[i + 1 : j + 1])
        i = j + 1
    return "".join(out), sorted(changed)
