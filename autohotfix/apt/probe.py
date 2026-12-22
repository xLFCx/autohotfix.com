# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read-only apt probes, the recorded index refresh, rollback copies (decisions 0021, 0028, 0043).

Every command is a fixed argv list run as the SSH user, behind an ``env`` prefix; each
package name or version is its own argv element after ``--``. A probe that could not run
raises: "could not look" is never reported as a state.
"""

from __future__ import annotations

from collections.abc import Mapping

from autohotfix.apt.parse import (
    ARCH_RE,
    NAME_RE,
    AptParseError,
    SimResult,
    deb_filename,
    parse_dpkg_query,
    parse_simulate,
    shipped_units,
)
from autohotfix.lanes.result import Step
from autohotfix.target.reread import run_read
from autohotfix.target.runner import Result, Runner, TargetUnreachable

ENV = ["env", "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C", "LANG=C"]
ARCHIVES = "/var/cache/apt/archives"
SAVE_DIR = "/var/cache/autohotfix/debs"
_LOCK_MARKS = ("could not get lock", "lock-frontend")
# apt exits 0 on these: the old index was kept, so the listing after it may miss updates
_STALE_MARKS = ("failed to fetch", "index files failed to download", "index files will be used")
_DETAIL_MAX = 300
_QUERY_FORMAT = "${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n"


class AptBusy(Exception):
    """Another package manager holds the apt/dpkg lock."""


class AptProbeFailed(Exception):
    """A probe could not run or returned an unexpected shape."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _run(runner: Runner, argv: list[str], what: str, timeout: float = 60.0, *,
         read_only: bool = False) -> Result:  # fmt: skip
    """``read_only``: a dropped connection is tried once more. Only for the reads that check
    an install; never for a command that writes."""
    try:
        if read_only:
            res = run_read(runner, ENV + argv, timeout=timeout)
        else:
            res = runner.run(ENV + argv, timeout=timeout)
    except TargetUnreachable as e:
        raise AptProbeFailed(f"{what}: unreachable") from e
    if res.timed_out:
        raise AptProbeFailed(f"{what}: timed out")
    if res.overflow:
        raise AptProbeFailed(f"{what}: output larger than the cap")
    return res


def _text(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def _lock_check(res: Result, what: str) -> None:
    low = _text(res.stderr + b"\n" + res.stdout).lower()
    if res.rc != 0 and any(m in low for m in _LOCK_MARKS):
        raise AptBusy(f"{what}: the apt/dpkg lock is held")


def _spec(name: str) -> str:
    """Validate `name` or `name:arch` (as apt prints a multiarch package)."""
    base, sep, arch = name.partition(":")
    if not NAME_RE.fullmatch(base) or (sep and not ARCH_RE.fullmatch(arch)):
        raise ValueError(f"invalid package name {name!r}")
    return name


def refresh_index(runner: Runner) -> Step:
    """`apt-get update`: the one metadata write allowed before the change (recorded, not a
    preview). `ok` is False when apt exited 0 but kept an old index (a mirror, DNS or key
    problem): the updates it lists are real, "nothing pending" is not (0021)."""
    what = "apt-get update"
    res = _run(runner, ["apt-get", "update", "-q"], what, timeout=600.0)
    _lock_check(res, what)
    if res.rc != 0:
        raise AptProbeFailed(f"{what}: rc {res.rc}")
    warns = [
        ln for ln in _text(res.stdout + b"\n" + res.stderr).splitlines() if ln.startswith("W:")
    ]
    stale = [ln for ln in warns if any(m in ln.lower() for m in _STALE_MARKS)]
    return Step("index refresh", not stale, "; ".join(stale or warns)[:_DETAIL_MAX])


def simulate(runner: Runner) -> SimResult:
    what = "apt-get --simulate upgrade"
    argv = ["apt-get", "--simulate", "-q", "-o", "APT::Get::Show-Versions=1", "upgrade"]
    res = _run(runner, argv, what, timeout=300.0)
    _lock_check(res, what)
    if res.rc != 0:
        raise AptProbeFailed(f"{what}: rc {res.rc}")
    try:
        return parse_simulate(_text(res.stdout))
    except AptParseError as e:
        raise AptProbeFailed(f"{what}: unreadable output: {e}") from e


def pve_node(runner: Runner) -> bool:
    res = _run(runner, ["test", "-d", "/etc/pve"], "test -d /etc/pve")
    if res.rc not in (0, 1):
        raise AptProbeFailed(f"test -d /etc/pve: rc {res.rc}")
    return res.rc == 0


def _pick(found: dict[str, str], name: str, arch: str | None) -> str | None:
    """The row for a requested token: exact, else the native-multiarch `name:arch` row."""
    if name in found:
        return name
    if ":" in name:
        return None
    cands = [k for k in found if k.startswith(name + ":")]
    if arch and f"{name}:{arch}" in cands:
        return f"{name}:{arch}"
    if len(cands) > 1:
        raise AptParseError(f"ambiguous: {', '.join(sorted(cands))} for {name!r}")
    return cands[0] if cands else None


def installed(
    runner: Runner, names: list[str], archs: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Installed version of each requested token, keyed by that token; a missing one is a failure.

    dpkg prints a Multi-Arch: same package as `name:arch` while apt printed the bare name, so
    `name:<arch>` satisfies a bare request when it is the only such row or matches `archs[name]`.
    """
    wanted = [_spec(n) for n in names]
    if not wanted:
        return {}
    argv = ["dpkg-query", "-W", "-f", _QUERY_FORMAT, "--", *wanted]
    res = _run(runner, argv, "dpkg-query", read_only=True)
    if res.rc != 0:
        raise AptProbeFailed(f"dpkg-query: rc {res.rc}")
    out: dict[str, str] = {}
    missing = []
    try:
        found = parse_dpkg_query(_text(res.stdout))
        for n in wanted:
            key = _pick(found, n, (archs or {}).get(n))
            if key is None:
                missing.append(n)
            else:
                out[n] = found[key]
    except AptParseError as e:
        raise AptProbeFailed(f"dpkg-query: unreadable output: {e}") from e
    if missing:
        raise AptProbeFailed(f"dpkg-query: no installed version for {', '.join(missing)}")
    return out


def ships_services(runner: Runner, names: list[str]) -> dict[str, tuple[str, ...]]:
    """token -> the service units its `dpkg -L` lists (decision 0036; () = none)."""
    wanted = [_spec(n) for n in names]
    out: dict[str, tuple[str, ...]] = {}
    for n in wanted:
        res = _run(runner, ["dpkg", "-L", "--", n], f"dpkg -L {n}")
        if res.rc != 0:
            raise AptProbeFailed(f"dpkg -L {n}: rc {res.rc}")
        out[n] = shipped_units(_text(res.stdout))
    return out


def _have(runner: Runner, path: str) -> bool:
    res = _run(runner, ["test", "-f", path], f"test -f {path}")
    if res.rc not in (0, 1):
        raise AptProbeFailed(f"test -f {path}: rc {res.rc}")
    return res.rc == 0


def rollback_copy(runner: Runner, name: str, old: str, arch: str) -> str | None:
    """Path of a .deb of the installed version `old`, or None when none can be had (decision 0028).

    Callers pass the BARE package name and the architecture separately; a qualified
    `name:arch` raises ValueError. The download names the package's own architecture
    (`name:arch=old`; bare `name=old` for `all`), so a foreign-arch package gets its own .deb.
    """
    fname = deb_filename(name, old, arch)  # validates name (bare), version and arch
    cached = f"{ARCHIVES}/{fname}"
    if _have(runner, cached):
        return cached
    saved = f"{SAVE_DIR}/{fname}"
    if _have(runner, saved):
        return saved
    made = _run(runner, ["install", "-d", "-m", "0700", "--", SAVE_DIR], "install -d")
    if made.rc != 0:
        return None
    spec = f"{name}={old}" if arch == "all" else f"{name}:{arch}={old}"
    dl = _run(
        runner,
        ["env", "-C", SAVE_DIR, "apt-get", "download", "-q", "--", spec],
        f"apt-get download {name}",
        timeout=300.0,
    )
    if dl.rc != 0:
        return None
    return saved if _have(runner, saved) else None


def dpkg_audit(runner: Runner) -> Step:
    res = _run(runner, ["dpkg", "--audit"], "dpkg --audit", read_only=True)
    out = _text(res.stdout).strip()
    if res.rc != 0:
        raise AptProbeFailed(f"dpkg --audit: rc {res.rc}")
    if out:
        return Step("dpkg audit", False, out[:_DETAIL_MAX])
    return Step("dpkg audit", True, "")
