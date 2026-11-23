# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""DEPENDENTS_SNIPPET run for real in a local temp venv (no network: the venv's pip comes
from the bundled ensurepip wheel) + parse_dependents shape checks (decision 0009)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from autohotfix.lanes._pipparse import Malformed, parse_dependents
from autohotfix.lanes._snippets import DEPENDENTS_SNIPPET


def _site_packages(venv: Path) -> Path:
    found = list(venv.glob("lib/python*/site-packages"))
    assert len(found) == 1, found
    return found[0]


def _dist(site: Path, name: str, version: str, requires: list[str] = ()) -> None:
    d = site / f"{name}-{version}.dist-info"
    d.mkdir()
    lines = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}"]
    lines += [f"Requires-Dist: {r}" for r in requires]
    (d / "METADATA").write_text("\n".join(lines) + "\n")


def _make_venv(path: Path, *, with_pip: bool) -> Path:
    argv = [sys.executable, "-m", "venv"]
    if not with_pip:
        argv.append("--without-pip")
    try:
        cp = subprocess.run([*argv, str(path)], capture_output=True, timeout=300, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        pytest.skip(f"cannot create a venv here: {e}")
    if cp.returncode != 0:
        pytest.skip(f"cannot create a venv here: {cp.stderr.decode(errors='replace')[-200:]}")
    return path / "bin" / "python"


@pytest.fixture(scope="module")
def venv(tmp_path_factory) -> Path:
    """examplepkg 1.5 + three dependents of it, one of which is the target of a change."""
    root = tmp_path_factory.mktemp("depvenv")
    py = _make_venv(root / "v", with_pip=True)
    site = _site_packages(root / "v")
    _dist(site, "examplepkg", "1.5")
    _dist(site, "otherapp", "4.1.0", ["examplepkg<2", "requests>=2"])
    _dist(site, "extrauser", "0.3", ['examplepkg<1.8; extra == "fast"'])
    _dist(site, "py2only", "1.0", ['examplepkg<1.0; python_version < "3"'])
    _dist(site, "Mixed_Case.Pkg", "2.0", ["examplepkg>=1.9"])
    return py


def _run(py: Path, arg: object) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(py), "-I", "-c", DEPENDENTS_SNIPPET, json.dumps(arg)],
        capture_output=True,
        timeout=120,
        check=False,
    )


def _blocked(py: Path, targets: dict, replaced: dict | None = None) -> list:
    cp = _run(py, {"targets": targets, "replaced": replaced or {}})
    assert cp.returncode == 0, cp.stderr
    return [list(e) for e in parse_dependents(cp.stdout)]


def test_target_outside_a_dependents_range_is_blocked(venv):
    assert _blocked(venv, {"examplepkg": "2.0"}) == [["examplepkg", "otherapp", "4.1.0", "<2"]]


def test_target_inside_every_range_is_not_blocked(venv):
    assert _blocked(venv, {"examplepkg": "1.9"}) == []


def test_extra_marker_is_skipped_and_false_marker_is_not_applied(venv):
    """extrauser (<1.8 under extra) and py2only (<1.0 under python 2) never block 1.9."""
    assert _blocked(venv, {"examplepkg": "1.9"}) == []


def test_names_are_canonical_and_entries_sorted(venv):
    got = _blocked(venv, {"ExamplePKG": "1.7"})
    assert got == [["examplepkg", "mixed-case-pkg", "2.0", ">=1.9"]]


def test_dependent_being_replaced_uses_its_new_requirements(venv):
    """otherapp is changed to 5.0 whose new requires_dist admits examplepkg 2.0."""
    targets = {"examplepkg": "2.0", "otherapp": "5.0"}
    assert _blocked(venv, targets, {"otherapp": ["examplepkg<3"]}) == []
    got = _blocked(venv, targets, {"otherapp": ["examplepkg<1.6"]})
    assert got == [["examplepkg", "otherapp", "5.0", "<1.6"]]


def test_replaced_entry_for_a_package_not_installed_is_ignored(venv):
    """A newly added package is not a dependent of anything yet."""
    targets = {"examplepkg": "1.9", "brandnew": "1.0"}
    assert _blocked(venv, targets, {"brandnew": ["examplepkg<1.6"]}) == []


def test_prints_exactly_one_line(venv):
    cp = _run(venv, {"targets": {"examplepkg": "2.0"}, "replaced": {}})
    assert cp.returncode == 0
    assert cp.stdout.count(b"\n") == 1 and cp.stdout.endswith(b"\n")


@pytest.mark.parametrize(
    "arg",
    ["not json", {"targets": {}}, {"targets": {"examplepkg": "not a version!"}, "replaced": {}}],
)
def test_bad_input_exits_4_with_nothing_on_stdout(venv, arg):
    cp = subprocess.run(
        [
            str(venv),
            "-I",
            "-c",
            DEPENDENTS_SNIPPET,
            arg if isinstance(arg, str) else json.dumps(arg),
        ],
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert cp.returncode == 4
    assert cp.stdout == b""


def test_writes_nothing_into_the_venv(venv):
    root = venv.parent.parent

    def snap() -> dict[str, int]:
        out = {}
        for dp, dns, fns in os.walk(root):
            for n in dns + fns:
                p = os.path.join(dp, n)
                out[p] = os.lstat(p).st_mtime_ns
        return out

    before = snap()
    _blocked(venv, {"examplepkg": "2.0"})
    assert snap() == before


def test_without_pips_packaging_exits_3(tmp_path):
    py = _make_venv(tmp_path / "bare", with_pip=False)
    cp = _run(py, {"targets": {"examplepkg": "2.0"}, "replaced": {}})
    assert cp.returncode == 3, cp.stderr
    assert cp.stdout == b""


# ---------------------------------------------------------------- parse_dependents (strict)


def test_parse_dependents_accepts_the_snippet_shape():
    out = b'{"blocked": [["a", "b", "1.0", "<2"], ["a", "c", "2.0", ">=3"]]}\n'
    assert parse_dependents(out) == (("a", "b", "1.0", "<2"), ("a", "c", "2.0", ">=3"))
    assert parse_dependents(b'{"blocked": []}\n') == ()


@pytest.mark.parametrize(
    "out",
    [
        b"",
        b"garbage\n",
        b'{"blocked": []}',
        b'{"blocked": []}\n{"blocked": []}\n',
        b"[]\n",
        b'{"blocked": [], "x": 1}\n',
        b'{"blocked": {}}\n',
        b'{"blocked": [["a", "b", "1.0"]]}\n',
        b'{"blocked": [["a", "b", "1.0", 2]]}\n',
        b'{"blocked": [["a", "", "1.0", "<2"]]}\n',
        b'{"blocked": [["a", "c", "1.0", "<2"], ["a", "b", "1.0", "<2"]]}\n',
        b'{"blocked": [["a", "b", "1.0", "<2"], ["a", "b", "1.0", "<2"]]}\n',
    ],
)
def test_parse_dependents_rejects_any_other_shape(out):
    with pytest.raises(Malformed):
        parse_dependents(out)
