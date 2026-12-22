# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Fleet-leak gate: refuse private network details in files headed for a public repo.

Usage: python -m tools.leak_gate [--denylist PATH] [--paths-from-nul FILE] [--no-file-names]
                                 [--name-rules with|without|only]
                                 [--stdin [--label NAME]] [PATHS...]

Rules: private IPv4, private IPv6 (ULA, link-local), ntfy hosts that are not example hosts,
absolute paths under /var/www, /opt, /etc, /root and /home (minus ALLOWED_PATH_PREFIXES),
`svc-<name>` account names, secret shapes (SECRET_RULES), internal names (NAME_RULES: session
names, guest ids), and every denylist entry. Each file's own name is checked too, reported as `path: file name: reason`.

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

# Absolute paths that are fine to appear in public code: the appliance's own locations and
# standard system files. Each entry matches itself and anything below it. Keep this short;
# prefer building a sample from parts over widening it.
ALLOWED_PATH_PREFIXES = (
    "/opt/autohotfix",
    "/etc/autohotfix",
    "/var/lib/autohotfix",
    "/etc/ssh",
    "/etc/os-release",
    "/etc/apt",
    "/etc/cron.d",
    "/etc/systemd",
    "/etc/init.d",
    "/etc/hosts",
    "/etc/passwd",
    "/etc/group",
    "/etc/sudoers",
    "/etc/nginx",
    "/etc/apache2",
    "/etc/pve",
    "/etc/kernel/proxmox-boot-uuids",  # proxmox-boot-tool's ESP list (the reboot fallback)
    "/etc/machine-id",  # systemd's machine id (the reboot self-guard)
    # The downloadable Alpine image's own OS files (0078 r9).
    "/etc/inittab",
    "/etc/init.d/autohotfix-",  # a trailing "-" is a file-name prefix, not a directory
    "/etc/conf.d/autohotfix-",
    "/etc/crontabs",
    "/etc/network/interfaces",
    "/etc/udhcpc",
    "/etc/hostname",
    "/etc/fstab",
    "/etc/apk",
    "/etc/motd",
    "/etc/sysctl.d/autohotfix.conf",  # the image's link protections
    "/etc/resolv.conf",  # the image's network setup writes it
    "/run/autohotfix",
)


def _allowed(found: str, prefix: str) -> bool:
    """A prefix matches itself and anything below it; one ending in "-" is a file-name prefix."""
    if prefix.endswith("-"):
        return found.startswith(prefix)
    return found == prefix or found.startswith(prefix + "/")


# A path needs at least one character after the directory, so a bare "/opt/" is not a hit.
PATH_RE = re.compile(r"(?<![A-Za-z0-9_.~$-])/(?:var/www|opt|etc|root|home)/[^\s'\"`<>)\]},;:]+")
SVC_RE = re.compile(r"\bsvc-[a-z0-9-]{2,}")
# Candidate IPv6 literals; each is parsed with `ipaddress`, so times and MACs fall away.
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
# Prefixes written without "::" so this file holds no private-range literal.
_V6_BASES = (("fc00", 7, "ULA"), ("fe80", 10, "link-local"))
PRIVATE_V6 = [(ipaddress.ip_network(f"{b}::/{n}"), kind) for b, n, kind in _V6_BASES]
# (name, regex, reason): secret shapes.
SECRET_RULES = (
    (
        "private-key",
        re.compile(
            r"-----BEGIN (?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED) PRIVATE KEY|PRIVATE KEY"
            r"|PGP PRIVATE KEY BLOCK)-----"
        ),
        "private key header",
    ),
    ("aws-key", re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"), "GitHub token"),
    ("stripe-live", re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{16,}"), "Stripe live key"),
    ("slack-token", re.compile(r"xox[abposr]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (
        "jwt",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "JWT-shaped token",
    ),
)
# (name, regex, reason): internal names that no denylist can list ahead of time. Kept narrow, so
# "root-owned", "root-1", "root-ca", vmid=101, vm-101-disk-0 and "VM 512 MiB" stay clean.
# The pre-push hook applies these to commits newer than its NAME_RULES_BASE only.
NAME_RULES = (
    (
        "session",
        re.compile(
            r"(?<![A-Za-z0-9])root-(?!ca\b)"
            r"(?:[0-9a-f]{2}|(?=[a-f]*[0-9])[0-9a-f]{3,6})(?![A-Za-z0-9])"
        ),
        "session name",
    ),
    (
        "guest-id",
        re.compile(
            r"(?<![A-Za-z0-9_-])(?:VM|CT|LXC|vm|ct|lxc) ?#?[1-9][0-9]{2,3}"
            r"(?![0-9A-Za-z_]|\.[0-9]| ?(?:[KMGT]i?B|MHz|ms)\b)"
        ),
        "virtual machine or container id",
    ),
)
NAME_RULE_MODES = ("with", "without", "only")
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


def is_private_ipv4(text: str) -> bool:
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(addr in net for net in PRIVATE_NETS)


def _name_reasons(text: str) -> list[str]:
    return [why for _name, rx, why in NAME_RULES if rx.search(text)]


def _scan_line(text: str, deny: list[str], name_rules: str = "with") -> list[str]:
    if name_rules == "only":
        return _name_reasons(text)
    reasons = _name_reasons(text) if name_rules == "with" else []
    for m in IPV4_RE.finditer(text):
        if is_private_ipv4(m.group()):
            reasons.append(f"private IPv4 {m.group()}")
    for m in NTFY_RE.finditer(text):
        if not _is_example_host(m.group(1)):
            reasons.append("ntfy host that is not an example host")
    for m in PATH_RE.finditer(text):
        found = m.group()
        if ".." in found.split("/"):
            reasons.append("absolute path with a .. component")
        elif not any(_allowed(found, a) for a in ALLOWED_PATH_PREFIXES):
            reasons.append("absolute path outside the appliance's own locations")
    if SVC_RE.search(text):
        reasons.append("service account name (svc-...)")
    for m in IPV6_RE.finditer(text):
        try:
            v6 = ipaddress.IPv6Address(m.group())
        except ValueError:
            continue
        for net, kind in PRIVATE_V6:
            if v6 in net:
                reasons.append(f"private IPv6 ({kind}) {m.group()}")
    for _name, rx, why in SECRET_RULES:
        if rx.search(text):
            reasons.append(why)
    low = text.lower()
    for d in deny:
        if d in low:
            reasons.append("denylist entry")
    return reasons


def _display_name(path: Path, roots: tuple[Path, ...]) -> str:
    """The file's own name for name checks: relative to a scan root, else the base name
    (an absolute checkout location is not part of the file's name)."""
    if not path.is_absolute():
        return path.as_posix()
    for root in roots:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            continue
    return path.name


def _lower(deny: list[str]) -> list[str]:
    """The denylist as the rules match it: lowercased, empty entries dropped."""
    return [d.lower() for d in deny if d]


def name_hits(path: Path | str, deny: list[str], *, shown: str | None = None) -> list[Hit]:
    """File-name hits (line 0, reason `file name: …`) for `path`, matching `shown` if given."""
    return [
        Hit(Path(path), 0, f"file name: {r}")
        for r in _scan_line(str(path) if shown is None else shown, _lower(deny))
    ]


def scan_text(
    text: str, deny: list[str], label: Path | str, *, name_rules: str = "with"
) -> list[Hit]:
    """Hits in a text blob (a commit message, a patch stream); no file-name check."""
    deny = _lower(deny)
    hits: list[Hit] = []
    for n, line in enumerate(text.splitlines(), 1):
        hits += [Hit(Path(label), n, r) for r in _scan_line(line, deny, name_rules)]
    return hits


def scan(
    paths: list[Path],
    deny: list[str],
    skipped: list[Path] | None = None,
    *,
    names: bool = True,
    roots: tuple[Path, ...] = (),
) -> list[Hit]:
    """Hits in `paths`. Files holding NUL bytes are not scanned; they go to `skipped`.

    A hit with line 0 is a file-name hit (its reason starts `file name: `)."""
    deny = _lower(deny)
    hits: list[Hit] = []
    for path in paths:
        path = Path(path)
        if names:
            hits += name_hits(path, deny, shown=_display_name(path, roots))
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise DidNotRun(f"cannot read {path}: {exc}") from exc
        if b"\0" in data:
            if skipped is not None:
                skipped.append(path)
            continue
        hits += scan_text(data.decode("utf-8", "replace"), deny, path)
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
    """Run the gate. An unexpected crash is exit 2 (did not run), never 1 (hits)."""
    try:
        return _main(argv)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - any crash must read as did-not-run
        print(f"leak_gate: did not run: unexpected {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def _main(argv: list[str] | None) -> int:
    ap = argparse.ArgumentParser(prog="leak_gate", description=__doc__.split("\n")[0])
    ap.add_argument("--denylist", type=Path)
    ap.add_argument("--paths-from-nul", type=Path, help="file of NUL-separated explicit paths")
    ap.add_argument(
        "--names-from-nul",
        type=Path,
        help="file of NUL-separated names to check as file names only (no contents are read)",
    )
    ap.add_argument("--no-file-names", action="store_true", help="skip the file-name check")
    ap.add_argument("--stdin", action="store_true", help="scan text from stdin, not files")
    ap.add_argument(
        "--name-rules",
        choices=NAME_RULE_MODES,
        default="with",
        help="--stdin only: run the internal-name rules too, leave them out, or run only them",
    )
    ap.add_argument("--label", default="<stdin>", help="name shown for --stdin hits")
    ap.add_argument("paths", nargs="*", type=Path)
    args = ap.parse_args(argv)
    if args.name_rules != "with" and not args.stdin:
        ap.error("--name-rules needs --stdin")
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
        if args.names_from_nul:
            try:
                raw = args.names_from_nul.read_bytes()
            except OSError as exc:
                raise DidNotRun(f"cannot read name list: {exc}") from exc
            names = [x.decode("utf-8", "surrogateescape") for x in raw.split(b"\0") if x]
            return _report([h for n in names for h in name_hits(n, deny)])
        if args.stdin:
            text = sys.stdin.buffer.read().decode("utf-8", "replace")
            hits = scan_text(text, deny, args.label, name_rules=args.name_rules)
            return _report(hits)
        roots = tuple(p.resolve() for p in args.paths if p.is_dir())
        files = collect(args.paths)
        if not files:
            raise DidNotRun("no files scanned")
        skipped: list[Path] = []
        hits = scan(files, deny, skipped, names=not args.no_file_names, roots=roots)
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
    return _report(hits)


def _report(hits: list[Hit]) -> int:
    for h in hits:
        print(f"{h.path}: {h.reason}" if h.line == 0 else f"{h.path}:{h.line}: {h.reason}")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
