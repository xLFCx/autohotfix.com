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
    """A pin for a managed package cannot be edited safely (hashes, line continuation, or
    the package pinned on more than one line)."""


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


def _same(a: str, b: str) -> bool:
    """PEP 440 equality (1.0 == 1.0.0); an unparseable pin is never equal."""
    try:
        return Version.parse(a) == Version.parse(b)
    except (ValueError, TypeError):
        return False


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
    pinned_at: dict[str, int] = {}  # normalised name -> first physical line number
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
            if norm in pinned_at:
                # One pin per package: lines split by markers cannot all take one version.
                raise PinSyncRefused(
                    f"{norm}: pinned on more than one line ({pinned_at[norm]}, {i + 1})"
                )
            pinned_at[norm] = i + 1
            m = _PIN_RE.fullmatch(body)
            if (
                continued
                or "--hash" in logical
                or m is None
                or not _REST_OK.fullmatch(m["rest"])
                or m["ver"].endswith("*")
            ):
                raise PinSyncRefused(f"{norm}: cannot safely edit pin line {i + 1}: {content}")
            if not _same(m["ver"], wanted[norm]):
                changed.add(norm)
                eol = first[len(content) :]
                first = bom + m["head"] + wanted[norm] + m["rest"] + eol
        out.append(first)
        out.extend(lines[i + 1 : j + 1])
        i = j + 1
    return "".join(out), sorted(changed)


def pinned_names(text: str) -> frozenset[str]:
    """Normalised names that some line of `text` pins with `==` (not `===`, not a range)."""
    names: set[str] = set()
    for line in _LINES.findall(text):
        body = _split_eol(line)[0].removeprefix("\ufeff")
        m = _PIN_RE.fullmatch(body)
        if m is not None and not body.lstrip().startswith(("#", "-")):
            names.add(normalize_name(m["name"]))
    return frozenset(names)


def first_include_line(text: str) -> str | None:
    """The first `-r`/`--requirement`/`-c`/`--constraint` line (stripped), else None."""
    for line in _LINES.findall(text):
        body = _split_eol(line)[0].removeprefix("\ufeff").strip()
        if body.startswith(("-r", "--requirement", "-c", "--constraint")):
            return body
    return None
