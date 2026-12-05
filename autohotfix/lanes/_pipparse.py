# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Strict parsers and pure checks for what the pip lane reads back from a target. Anything
off-shape raises Malformed (a ValueError): the caller decides whether that is did_not_run
(before install) or failed."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from autohotfix.engine.decide import Change, Row
from autohotfix.versions import InvalidVersion, Version, normalize_name

_SHA_RE = re.compile(r"[0-9a-f]{64}")
_REQ_RE = re.compile(r"\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)")


class Malformed(ValueError):
    """Output from the target is not the expected shape."""


@dataclass(frozen=True)
class Fingerprint:
    size: int
    mtime_ns: int
    sha256: str
    installed: tuple[tuple[str, str], ...]  # sorted (normalised name, version)

    def versions(self) -> dict[str, str]:
        return dict(self.installed)


def _int(v: object) -> int:
    if isinstance(v, bool) or not isinstance(v, int):
        raise Malformed(f"expected integer, got {v!r}")
    return v


def _json(stdout: bytes) -> object:
    try:
        return json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise Malformed(f"not JSON: {e}") from e


def parse_fingerprint(stdout: bytes) -> Fingerprint:
    if stdout.count(b"\n") != 1 or not stdout.endswith(b"\n"):
        raise Malformed("fingerprint is not exactly one line")
    body = _json(stdout)
    if not isinstance(body, dict) or set(body) != {"manifest", "installed"}:
        raise Malformed("fingerprint keys are not exactly manifest, installed")
    m, inst = body["manifest"], body["installed"]
    if not isinstance(m, list) or len(m) != 3:
        raise Malformed("manifest is not [size, mtime_ns, sha256]")
    size, mtime = _int(m[0]), _int(m[1])
    if size < 0 or not isinstance(m[2], str) or not _SHA_RE.fullmatch(m[2]):
        raise Malformed("manifest size or sha256 malformed")
    if not isinstance(inst, list):
        raise Malformed("installed is not a list")
    pairs: list[tuple[str, str]] = []
    for item in inst:
        if (
            not isinstance(item, list)
            or len(item) != 2
            or not all(isinstance(x, str) and x for x in item)
        ):
            raise Malformed(f"installed entry malformed: {item!r}")
        if normalize_name(item[0]) != item[0]:
            raise Malformed(f"installed name not normalised: {item[0]!r}")
        pairs.append((item[0], item[1]))
    names = [n for n, _ in pairs]
    if names != sorted(set(names)):
        raise Malformed("installed names not sorted and unique")
    return Fingerprint(size, mtime, m[2], tuple(pairs))


def _report_items(stdout: bytes) -> list[tuple[str, str, tuple[str, ...]]]:
    body = _json(stdout)
    if not isinstance(body, dict) or not isinstance(body.get("install"), list):
        raise Malformed("report has no install list")
    out: list[tuple[str, str, tuple[str, ...]]] = []
    for item in body["install"]:
        md = item.get("metadata") if isinstance(item, dict) else None
        if not isinstance(md, dict):
            raise Malformed("install entry has no metadata object")
        name, version = md.get("name"), md.get("version")
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            raise Malformed("install entry metadata lacks name or version")
        req = md.get("requires_dist", [])  # pip omits the key when there are none
        if not isinstance(req, list) or not all(isinstance(r, str) for r in req):
            raise Malformed(f"requires_dist of {name} is not a list of strings")
        out.append((name, version, tuple(req)))
    return out


def parse_report(stdout: bytes) -> list[tuple[str, str]]:
    """pip --report JSON -> [(name as reported, version)] from install[].metadata."""
    return [(n, v) for n, v, _ in _report_items(stdout)]


def parse_requires(stdout: bytes) -> dict[str, tuple[str, ...]]:
    """pip --report JSON -> {normalised name: install[].metadata.requires_dist} (0009)."""
    return {normalize_name(n): r for n, _, r in _report_items(stdout)}


def parse_dependents(stdout: bytes) -> tuple[tuple[str, str, str, str], ...]:
    """DEPENDENTS_SNIPPET output -> sorted unique (target, dependent, version, specifier)."""
    if stdout.count(b"\n") != 1 or not stdout.endswith(b"\n"):
        raise Malformed("dependents output is not exactly one line")
    body = _json(stdout)
    if not isinstance(body, dict) or set(body) != {"blocked"}:
        raise Malformed("dependents keys are not exactly blocked")
    if not isinstance(body["blocked"], list):
        raise Malformed("blocked is not a list")
    out: list[tuple[str, str, str, str]] = []
    for e in body["blocked"]:
        if not isinstance(e, list) or len(e) != 4 or not all(isinstance(x, str) for x in e):
            raise Malformed(f"blocked entry malformed: {e!r}")
        if not all(e[:3]):
            raise Malformed(f"blocked entry has an empty name or version: {e!r}")
        out.append((e[0], e[1], e[2], e[3]))
    if out != sorted(set(out)):
        raise Malformed("blocked entries not sorted and unique")
    return tuple(out)


def pip_check_lines(stdout: bytes) -> list[str]:
    """`pip check` problem lines, trailing whitespace stripped, blank lines dropped (0020)."""
    text = stdout.decode("utf-8", "replace")
    return [ln.rstrip() for ln in text.splitlines() if ln.strip()]


def parse_artifacts(stdout: bytes) -> dict[str, str]:
    """pip --report JSON -> {normalised name: install[].download_info.url}. Strict: only a
    str url on a dict download_info is taken; anything else is omitted, never raised on.
    Call after parse_report accepted the same bytes."""
    out: dict[str, str] = {}
    try:
        body = _json(stdout)
    except Malformed:
        return out
    install = body.get("install") if isinstance(body, dict) else None
    for item in install if isinstance(install, list) else ():
        md = item.get("metadata") if isinstance(item, dict) else None
        info = item.get("download_info") if isinstance(item, dict) else None
        name = md.get("name") if isinstance(md, dict) else None
        if not isinstance(name, str) or not isinstance(info, dict):
            continue
        u = info.get("url")
        if type(u) is str and u:
            try:
                out[normalize_name(name)] = u
            except ValueError:
                continue
    return out


_SHA256 = re.compile(r"[0-9a-f]{64}")


def parse_hashes(stdout: bytes) -> dict[str, str]:
    """pip --report JSON -> {normalised name: install[].download_info.archive_info sha256}.
    Strict like parse_artifacts: only a 64-hex lowercase `hashes.sha256` (or a legacy
    `hash: "sha256=<hex>"`) is taken; anything else is omitted, never raised on."""
    out: dict[str, str] = {}
    try:
        body = _json(stdout)
    except Malformed:
        return out
    install = body.get("install") if isinstance(body, dict) else None
    for item in install if isinstance(install, list) else ():
        md = item.get("metadata") if isinstance(item, dict) else None
        info = item.get("download_info") if isinstance(item, dict) else None
        name = md.get("name") if isinstance(md, dict) else None
        arch = info.get("archive_info") if isinstance(info, dict) else None
        if not isinstance(name, str) or not isinstance(arch, dict):
            continue
        hashes = arch.get("hashes")
        h = hashes.get("sha256") if isinstance(hashes, dict) else None
        if h is None:
            legacy = arch.get("hash")
            if type(legacy) is str and legacy.startswith("sha256="):
                h = legacy[len("sha256=") :]
        if type(h) is str and _SHA256.fullmatch(h):
            try:
                out[normalize_name(name)] = h
            except ValueError:
                continue
    return out


def _logical_lines(text: str) -> list[str]:
    out: list[str] = []
    buf = ""
    for line in text.splitlines():
        if line.endswith("\\") and not line.lstrip().startswith("#"):
            buf += line[:-1] + " "
            continue
        out.append(buf + line)
        buf = ""
    if buf:
        out.append(buf)
    return out


def exact_pins(text: str, name: str) -> list[str]:
    """Every `==` version (not `===`) the manifest pins for normalised `name`."""
    found: list[str] = []
    for line in _logical_lines(text):
        body = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].split(";", 1)[0]
        if body.lstrip().startswith("-"):
            continue
        m = _REQ_RE.fullmatch(body)
        if m is None or normalize_name(m[1]) != name or "@" in m[2]:
            continue
        for spec in m[2].split(","):
            spec = spec.strip()
            if spec.startswith("==") and not spec.startswith("==="):
                found.append(spec[2:].split()[0] if spec[2:].strip() else "")
    return found


def same_version(a: str, b: str) -> bool:
    try:
        return Version.parse(a) == Version.parse(b)
    except (InvalidVersion, ValueError, TypeError):
        return False


def verify_install(
    before: Fingerprint, after: Fingerprint, changes: tuple[Change, ...]
) -> list[str]:
    """0020: every change at its target; nothing else changed; manifest untouched by pip."""
    problems: list[str] = []
    was, now = before.versions(), after.versions()
    names = set()
    for c in changes:
        n = normalize_name(c.name)
        names.add(n)
        if n not in now or not same_version(now[n], c.new):
            problems.append(f"{n}: installed {now.get(n)}, expected {c.new}")
    others = sorted(n for n in set(was) | set(now) if n not in names and was.get(n) != now.get(n))
    if others:
        problems.append("unexpected changes: " + ", ".join(others))
    if after.sha256 != before.sha256:
        problems.append("manifest changed during install")
    return problems


def pin_check(text: str, changes: tuple[Change, ...]) -> tuple[bool, str]:
    """0010: each change is `==`-pinned at its new version, or not `==`-pinned at all."""
    notes: list[str] = []
    bad: list[str] = []
    for c in changes:
        pins = exact_pins(text, normalize_name(c.name))
        if not pins:
            notes.append(f"{c.name}: not pinned in manifest")
        elif not all(same_version(p, c.new) for p in pins):
            bad.append(f"{c.name}: pinned at {', '.join(pins)}, installed {c.new}")
        else:
            notes.append(f"{c.name}: pinned at {c.new}")
    return not bad, "; ".join(bad or notes)


_NO_WHEEL_RE = re.compile(
    rb"(?:No matching distribution found for|Could not find a version that satisfies the "
    rb"requirement) ([A-Za-z0-9][A-Za-z0-9._-]*==[^\s()]+)"
)


def no_wheel(stderr: bytes, reqs: list[str]) -> str | None:
    """With --only-binary=:all:, pip reports an sdist-only version as not found."""
    m = _NO_WHEEL_RE.search(stderr)
    if m is not None:
        return m[1].decode("ascii", "replace")
    if b"No matching distribution" in stderr or b"Could not find a version" in stderr:
        return ", ".join(reqs)
    return None


def requirements(row: Row) -> list[str] | None:
    try:
        for _, v in row.named:
            Version.parse(v)
        return [f"{normalize_name(n)}=={v}" for n, v in row.named]
    except (ValueError, InvalidVersion, TypeError):
        return None
