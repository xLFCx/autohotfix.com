# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip lane: only the exact PyPI file is installed (decision 0002, amended 2026-12-05, launch
review B5). The dry run and the install consult pypi.org alone (_consts); this checks that
every file the dry run chose is a files.pythonhosted.org wheel whose sha256 PyPI publishes for
that release, and that the tree installs from PyPI alone (its pip config and its manifest
name no other source). Only source_check runs a command (`pip config list`, a read).
"""

from __future__ import annotations

import json
import re

from autohotfix.engine.decide import Change, Decision
from autohotfix.lanes._common import _Lane, _short, _Stop
from autohotfix.lanes._pipparse import _logical_lines, same_version
from autohotfix.lanes._snippets import METADATA_SNIPPET
from autohotfix.lanes.pip._consts import PYPI_FILES
from autohotfix.registry import Fetcher, FetchError, LookupFailed, ReleaseInfo, pypi_release


def _pypi_file(url: str) -> bool:
    """A plain https://files.pythonhosted.org/ wheel URL: no query, fragment, space or quote."""
    return (
        url.startswith(PYPI_FILES)
        and url.endswith(".whl")
        and not any(ch in url for ch in "?#\"' \t\r\n\\")
        and "/../" not in url
    )


def _artifact_check(
    lane: _Lane, artifacts: dict[str, tuple[str, str]], decision: Decision, facts: dict
) -> str | None:
    """0002 (amended 2026-12-05, B5): every package to install is the exact file the dry run
    chose from pypi.org, a files.pythonhosted.org wheel whose sha256 PyPI publishes for that
    release. Returns None, or why it is refused (nothing is installed)."""
    bad: list[str] = []
    for c in decision.changes:  # decide() keeps no no-op: every change is installed
        art = artifacts.get(c.name)
        info = facts.get((c.name, c.new))
        if art is None:
            bad.append(
                f"{c.name}=={c.new}: no files.pythonhosted.org wheel with a sha256 in the plan"
            )
        elif not isinstance(info, ReleaseInfo) or art[1] not in info.sha256:
            bad.append(f"{c.name}=={c.new}: the planned file is not one PyPI lists for it")
    if not bad:
        lane.step("artifact_check", True, "every file is a PyPI wheel with PyPI's sha256")
        return None
    reason = "artifact: " + "; ".join(bad)
    lane.step("artifact_check", False, reason)
    return reason


class SourceRefused(_Stop):
    """The tree installs from somewhere other than PyPI: refused before the dry run."""

    def __init__(self, reason: str) -> None:
        super().__init__("did_not_run")
        self.reason = reason


_SHA256 = re.compile(r"[0-9a-f]{64}")
_CONF_LINE = re.compile(r"([A-Za-z0-9_.:-]+)\.([A-Za-z0-9_-]+)=(.*)")
_SOURCE_KEYS = {"index-url", "extra-index-url", "find-links", "no-index"}
_PYPI_INDEXES = {"https://pypi.org/simple", "https://pypi.org/simple/"}


def config_sources(stdout: bytes) -> list[str] | None:
    """`pip config list` -> each setting that names a package source other than PyPI, as
    `section.key`. None when a line cannot be read (did_not_run, never a pass)."""
    try:
        text = stdout.decode("utf-8")
    except UnicodeDecodeError:
        return None
    out: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        m = _CONF_LINE.fullmatch(line.strip())
        if m is None:
            return None
        key, value = m.group(2).lower(), m.group(3).strip().strip("'\"").strip()
        if key not in _SOURCE_KEYS:
            continue
        if key == "index-url" and value in _PYPI_INDEXES:
            continue
        if not value or (key == "no-index" and value.lower() in ("false", "no", "off", "0")):
            continue  # an empty source list, or no-index switched off
        out.append(f"{m.group(1)}.{key}")
    return out


def source_check(lane: _Lane, py: str) -> None:
    """0002 (amended 2026-12-05, B5 review C1): a tree whose pip config (global, site, the
    owner's) names another index or a find-links source may hold a private package that a
    same-name PyPI release would replace. autohotfix updates PyPI-only trees: refuse it."""
    res = lane.call("source_check", [py, "-I", "-B", "-m", "pip", "config", "list"])
    if res is None:
        raise _Stop("did_not_run")
    found = config_sources(res.stdout) if res.rc == 0 else None
    if found is None:
        lane.miss("source_check", f"pip config list unreadable (rc {res.rc})")
        raise _Stop("did_not_run")
    if found:
        reason = (
            "source: the tree's pip config names a package source other than PyPI ("
            + ", ".join(found)
            + "); autohotfix updates only trees that install from PyPI alone"
        )
        lane.step("source_check", False, reason)
        raise SourceRefused(reason)
    lane.step("source_check", True, "pip config names no other source")


_MANIFEST_SOURCE = re.compile(
    r"(?:-i|--index-url|--extra-index-url|-f|--find-links|--no-index|-e|--editable)(?=$|[=\s])"
)
_INCLUDE = re.compile(r"(?:-r|--requirement|-c|--constraint)(?=$|[=\s])")
_ARCHIVE = (".whl", ".zip", ".tar.gz", ".tgz", ".tar.bz2")


def manifest_sources(text: str) -> list[str]:
    """The manifest lines that name a package source other than PyPI: an index, find-links,
    or editable option, or a direct reference
    (`name @ <url>`, a URL, a path, an archive file). PyPI's own index URL is not one."""
    out: list[str] = []
    for line in _logical_lines(text.removeprefix("\ufeff")):
        body = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
        if not body:
            continue
        m = _MANIFEST_SOURCE.match(body)
        if m is not None:
            rest = body[m.end() :].lstrip("= \t").strip()
            if m.group(0) in ("-i", "--index-url") and rest in _PYPI_INDEXES:
                continue
            out.append(body)
        elif _INCLUDE.match(body):
            continue  # -r/-c: the pin pre-check (0010) judges includes
        elif " @ " in body or "/" in body or "\\" in body or body.lower().endswith(_ARCHIVE):
            out.append(body)
    return out


def _facts(fetcher: Fetcher, changes: tuple[Change, ...]) -> dict:
    facts: dict[tuple[str, str], ReleaseInfo | LookupFailed] = {}
    for c in changes:
        if c.old is not None and same_version(c.old, c.new):
            continue  # a no-op installs nothing; decide needs no facts for it
        try:
            facts[(c.name, c.new)] = pypi_release(fetcher, c.name, c.new)
        except LookupFailed as e:
            facts[(c.name, c.new)] = e
        except FetchError as e:
            facts[(c.name, c.new)] = LookupFailed(c.name, c.new, f"fetch failed: {e.reason}")
    return facts


def installed_metadata(lane: _Lane, py: str, changes: tuple[Change, ...]) -> dict[str, tuple]:
    """A preview read (before the 0015 proof): name -> (installed version, METADATA sha256,
    or None for an install without wheel METADATA) for every package the row replaces.
    Raises _Stop when it could not be read."""
    names = sorted(
        {c.name for c in changes if c.old is not None and not same_version(c.old, c.new)}
    )
    if not names:
        return {}
    res = lane.call("provenance_read", [py, "-I", "-B", "-c", METADATA_SNIPPET, json.dumps(names)])
    if res is None:
        raise _Stop("did_not_run")
    try:
        if res.rc != 0:
            raise ValueError(f"exited {res.rc}: {_short(res.stderr)}")
        body = json.loads(res.stdout)
        got = body["metadata"] if isinstance(body, dict) else None
        if not isinstance(got, dict):
            raise TypeError("no metadata object")
        out: dict[str, tuple] = {}
        for k, v in got.items():
            ok = isinstance(v, list) and len(v) == 2 and isinstance(v[0], str)
            if not ok or not (v[1] is None or (isinstance(v[1], str) and _SHA256.fullmatch(v[1]))):
                raise ValueError(f"bad entry for {k!r}")
            out[k] = (v[0], v[1])
    except (ValueError, TypeError, KeyError) as e:
        lane.miss("provenance_read", f"installed metadata unreadable: {e}")
        raise _Stop("did_not_run") from e
    lane.step("provenance_read", True, ", ".join(names))
    return out


def provenance_check(
    lane: _Lane, meta: dict[str, tuple], decision: Decision, fetcher: Fetcher
) -> str | None:
    """0002 (amended 2026-12-05, B5 review R1): each package the row replaces must be PyPI's
    build of its installed version: its METADATA sha256 is a core-metadata digest PyPI
    publishes for that release. A private package of the same name (whatever index or command
    installed it) fails, so a same-name PyPI release never replaces it. Returns None, or why
    the row is refused. Raises _Stop when PyPI could not be asked."""
    bad: list[str] = []
    for c in decision.changes:
        if c.old is None:
            continue  # nothing installed under this name: nothing to replace
        got = meta.get(c.name)
        if got is None or not same_version(got[0], c.old):
            bad.append(f"{c.name} {c.old}: the installed copy could not be read")
            continue
        if got[1] is None:  # no PyPI lookup can prove a copy without wheel METADATA
            bad.append(
                f"{c.name} {c.old}: installed without a wheel's METADATA (an .egg-info or "
                "legacy install), so it cannot be shown to be PyPI's build"
            )
            continue
        try:
            info = pypi_release(fetcher, c.name, c.old)
        except (LookupFailed, FetchError) as e:
            lane.miss("provenance", f"PyPI lookup for {c.name}=={c.old} failed: {e}")
            raise _Stop("did_not_run") from e
        if got[1] not in info.metadata_sha256:
            bad.append(f"{c.name} {c.old}: the installed copy is not PyPI's build of it")
    if not bad:
        lane.step("provenance", True, "every replaced package is PyPI's build")
        return None
    reason = (
        "provenance: "
        + "; ".join(bad)
        + " (a private, locally built or source-built copy: update it yourself)"
    )
    lane.step("provenance", False, reason)
    return reason
