# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Argument shapes of the `lane` command: the `--pkg` target per lane, and the operator's
per-run waivers with who and why (decision 0011).

- pip `--pkg name==version` (PEP 440); npm `--pkg name@version`, split on the LAST `@`
  (`@s/x@1.2.3` -> `@s/x`, `1.2.3`), the name checked by `npm_package_name`, the version
  by `SemVer.parse`.
- `--allow-new` / `--allow-major` / `--waive-age` (decision 0066) need `--by` and `--reason`:
  each non-empty, one printable line, at most 200 characters. A waiver without them is refused
  before any runner call or ledger row. `--by` / `--reason` without a waiver are accepted and
  recorded as given.
- `--tag` (`tag_arg`): the lanes' tag rule, refused by the parser (exit 2).
- `waivers_of` gives the `Waivers` for the change and the record that every ledger row of
  the run carries (`change_started`, `change_<lane>`, `lane_<lane>_plan`).
"""

from __future__ import annotations

import argparse
from pathlib import Path

from autohotfix.engine.decide import Waivers
from autohotfix.lanes._common import TAG_RE
from autohotfix.versions import InvalidVersion, Version, normalize_name
from autohotfix.versions.semver import SemVer, npm_package_name

MAX_WHO_WHY = 200


def pip_pkg(value: str) -> tuple[str, str]:
    name, sep, ver = value.partition("==")
    if not sep or not name or not ver or "==" in ver:
        raise argparse.ArgumentTypeError(f"--pkg must look like name==version, got {value!r}")
    try:
        norm = normalize_name(name)
        Version.parse(ver)
    except (ValueError, InvalidVersion) as e:
        raise argparse.ArgumentTypeError(f"bad --pkg {value!r}: {e}") from None
    return norm, ver


def npm_pkg(value: str) -> tuple[str, str]:
    name, sep, ver = value.rpartition("@")
    try:
        if not sep or not name:
            raise ValueError("must look like name@version")
        npm_package_name(name)
        SemVer.parse(ver)
    except (ValueError, InvalidVersion) as e:
        raise argparse.ArgumentTypeError(f"bad --pkg {value!r}: {e}") from None
    return name, ver


def tag_arg(value: str) -> str:
    """--tag: the lanes' own rule (it names backups and the marker), checked by the parser
    so a bad tag exits 2 before any runner call or ledger row."""
    if not TAG_RE.fullmatch(value):
        raise argparse.ArgumentTypeError(f"unsafe --tag {value!r}")
    return value


def one_line(value: str) -> str:
    """Who / why: non-empty, one printable line, at most MAX_WHO_WHY characters."""
    text = value.strip()
    if not text or not text.isprintable() or len(text) > MAX_WHO_WHY:
        raise argparse.ArgumentTypeError(
            f"must be one non-empty printable line of at most {MAX_WHO_WHY} characters"
        )
    return text


def who_arg(value: str) -> str:
    """one_line, except empty/blank passes so `_hold_cmd` keeps its own refusal text."""
    return one_line(value) if value.strip() else value


def add_key_args(p: argparse.ArgumentParser) -> None:
    """`--key F` (one key for every host) or `--keys-dir K` (`K/host-<id>.key`, the keys the
    import made; decision 0053 r5): exactly one, resolved by `target.keys.key_for`."""
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--key", type=Path, default=None, help="one SSH key for every host")
    g.add_argument("--keys-dir", type=Path, default=None, help="per-host keys K/host-<id>.key")


def add_waiver_args(lp: argparse.ArgumentParser) -> None:
    lp.add_argument("--allow-new", action="store_true")
    lp.add_argument("--allow-major", action="store_true")
    lp.add_argument("--waive-age", action="store_true", help="install a young release (0066)")
    lp.add_argument("--by", type=one_line, default=None, help="who waives (0011)")
    lp.add_argument("--reason", type=one_line, default=None, help="why (0011)")


def waiver_error(a: argparse.Namespace) -> str:
    """'' or a one-line refusal: a waiver without who and why (decision 0011)."""
    if (a.allow_new or a.allow_major or a.waive_age) and (a.by is None or a.reason is None):
        return (
            "--allow-new / --allow-major / --waive-age need --by and --reason "
            "(decisions 0011, 0066)"
        )
    return ""


def waivers_of(a: argparse.Namespace) -> tuple[Waivers, dict]:
    rec = {
        "allow_new": a.allow_new,
        "allow_major": a.allow_major,
        "waive_age": a.waive_age,
        "by": a.by,
        "reason": a.reason,
    }
    return Waivers(
        allow_new_packages=a.allow_new, allow_major=a.allow_major, waive_age=a.waive_age
    ), rec
