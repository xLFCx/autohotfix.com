# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A version scheme: how one ecosystem parses versions, tells a major bump and normalises
package names. `decide` runs every parse, normalise and major test through one, so a lane
for another ecosystem (npm: SemVer) reuses the same decisions (0001-0011).

Contract: `is_prerelease(v)` is True for a pre-release or dev build; `parse` raises a ValueError
subclass for a string it cannot read; parsed values compare with == / < / > and hash;
`normalize_name` raises ValueError for an invalid name.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from autohotfix.versions import dpkg, pep440, semver
from autohotfix.versions.pep440 import Version, is_major_bump, normalize_name


@dataclass(frozen=True)
class Scheme:
    name: str
    parse: Callable[[str], Any]
    is_major_bump: Callable[[Any, Any], bool]
    normalize_name: Callable[[str], str]
    is_prerelease: Callable[[Any], bool]


PEP440 = Scheme("pep440", Version.parse, is_major_bump, normalize_name, pep440.is_prerelease)
NPM = Scheme(
    "semver", semver.SemVer.parse, semver.is_major_bump, semver.npm_normalize, semver.is_prerelease
)
DPKG = Scheme(
    "dpkg", dpkg.DpkgVersion.parse, lambda a, b: False, dpkg.apt_normalize, lambda v: False
)
