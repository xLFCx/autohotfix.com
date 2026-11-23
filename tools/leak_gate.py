# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Fleet-leak gate: refuse private network details in files headed for a public repo.

Usage: python -m tools.leak_gate [--denylist PATH] [PATHS...]

Exit 0 clean, 1 hits (one `path:line: reason` per hit), 2 did not run (denylist given
but unreadable or empty, a path missing, no files scanned, or a text-like file that holds
NUL bytes, e.g. UTF-16, so it could not be scanned). Every file skipped as binary is named
on stderr as `path: skipped (binary)`.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from dataclasses import dataclass
from pathlib import Path

# (first octet, second octet, prefix length), assembled at runtime so this file
# holds no private-range literal that the gate would flag in itself.
_PRIVATE_BASES = ((10, 0, 8), (172, 16, 12), (192, 168, 16), (100, 64, 10))
PRIVATE_NETS = [ipaddress.ip_network(f"{a}.{b}.0.0/{n}") for a, b, n in _PRIVATE_BASES]
# Lookarounds, not \b: \b misses letter-prefixed forms like "x" + an address. Not preceded by a
# digit or "digit.", not followed by a digit or ".digit" (so a sentence-final "." still hits).
IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?!\d)(?!\.\d)")
NTFY_RE = re.compile(r"\bntfy\.([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)", re.IGNORECASE)
EXAMPLE_SUFFIXES = ("example.lan", "example.com", "example.org", "example.net", "example")
TEXT_LIKE = frozenset(
    {".py", ".md", ".txt", ".json", ".toml", ".yml", ".yaml", ".sh", ".sql", ".cfg", ".ini"}
    | {".html", ".js", ".ts", ".css"}
)
SKIP_DIRS = {".git", "__pycache__", ".venv", ".pytest_cache", ".ruff_cache", ".superpowers"}


@dataclass(frozen=True)
class Hit:
    path: Path
    line: int
    reason: str


class DidNotRun(Exception):
    pass


def _is_example_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in EXAMPLE_SUFFIXES)


def _scan_line(text: str, deny: list[str]) -> list[str]:
    reasons = []
    for m in IPV4_RE.finditer(text):
        try:
            addr = ipaddress.ip_address(m.group())
        except ValueError:
            continue
        if any(addr in net for net in PRIVATE_NETS):
            reasons.append(f"private IPv4 {m.group()}")
    for m in NTFY_RE.finditer(text):
        if not _is_example_host(m.group(1)):
            reasons.append("ntfy host that is not an example host")
    low = text.lower()
    for d in deny:
        if d in low:
            reasons.append("denylist entry")
    return reasons


def scan(paths: list[Path], deny: list[str], skipped: list[Path] | None = None) -> list[Hit]:
    """Hits in `paths`. Files holding NUL bytes are not scanned; they go to `skipped`."""
    deny = [d.lower() for d in deny if d]
    hits: list[Hit] = []
    for path in paths:
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            raise DidNotRun(f"cannot read {path}: {exc}") from exc
        if b"\0" in data:
            if skipped is not None:
                skipped.append(Path(path))
            continue
        for n, text in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            for reason in _scan_line(text, deny):
                hits.append(Hit(Path(path), n, reason))
    return hits


def load_denylist(path: Path) -> list[str]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DidNotRun(f"cannot read denylist {path}: {exc}") from exc
    entries = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.startswith("#")]
    if not entries:
        raise DidNotRun(f"denylist {path} has no entries")
    return entries


def collect(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and not SKIP_DIRS.intersection(f.relative_to(p).parts):
                    files.append(f)
        elif p.is_file():
            files.append(p)
        else:
            raise DidNotRun(f"no such file or directory: {p}")
    return files


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="leak_gate", description=__doc__.split("\n")[0])
    ap.add_argument("--denylist", type=Path)
    ap.add_argument("--paths-from-nul", type=Path, help="file of NUL-separated explicit paths")
    ap.add_argument("paths", nargs="*", type=Path)
    args = ap.parse_args(argv)
    try:
        if args.paths_from_nul:
            try:
                raw = args.paths_from_nul.read_bytes()
            except OSError as exc:
                raise DidNotRun(f"cannot read path list: {exc}") from exc
            args.paths += [
                Path(x.decode("utf-8", "surrogateescape")) for x in raw.split(b"\0") if x
            ]
        deny = load_denylist(args.denylist) if args.denylist else []
        files = collect(args.paths)
        if not files:
            raise DidNotRun("no files scanned")
        skipped: list[Path] = []
        hits = scan(files, deny, skipped)
        for p in skipped:
            print(f"{p}: skipped (binary)", file=sys.stderr)
        unscanned = [p for p in skipped if p.suffix.lower() in TEXT_LIKE]
        if unscanned:
            raise DidNotRun(
                f"{len(unscanned)} text-like file(s) hold NUL bytes and were not scanned"
            )
    except DidNotRun as exc:
        print(f"leak_gate: did not run: {exc}", file=sys.stderr)
        return 2
    for h in hits:
        print(f"{h.path}:{h.line}: {h.reason}")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
