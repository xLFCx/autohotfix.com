# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""0001 (amended 2026-12-22): the target of a pip row supports the venv's Python."""

from __future__ import annotations

import subprocess
import sys

import pytest

from autohotfix.lanes._snippets import PYTHON_VERSION_SNIPPET
from autohotfix.lanes.pip import PIP_LANE
from autohotfix.lanes.protocol import InventoryFailed
from autohotfix.target.runner import FakeRunner, Result
from tests.engine.test_run import OLD, _simple, mk  # noqa: F401
from tests.engine.test_run_cve import GHSA, CveEnv, _cve_doc, _fixed, _rows
from tests.lanes.test_pip_inventory import OWNER, PY, TREE


def _files(*pythons):
    return [
        {"upload_time_iso_8601": OLD, "yanked": False}
        | ({} if p == "-" else {"requires_python": p})
        for p in pythons
    ]


def _python(env, got="3.11.2"):
    calls = []

    def read(runner, tree):
        calls.append(tree.path)
        if isinstance(got, Exception):
            raise got
        return got

    env.lane.python_version = read
    return calls


def _bodies(env, *names, **releases):
    for n in names:
        env.fetcher.bodies[n] = {
            "releases": {k[1:].replace("_", "."): v for k, v in releases.items()}
        }


def test_the_newest_release_that_supports_the_python_is_the_target(mk):  # noqa: F811
    env = mk()
    _simple(env, names=("examplepkg", "second"))
    calls = _python(env)
    _bodies(env, "examplepkg", "second", v1_0_0=_files("-"), v1_1_0=_files(">=3.9", ">=3.9"),
            v1_2_0=_files(">=3.12", ">=3.12"), v2_0_0=_files(">=3.12"))  # fmt: skip
    report = env.run()
    assert [(r.name, r.target) for r in report.rows] == [
        ("examplepkg", "1.1.0"),
        ("second", "1.1.0"),
    ]
    assert len(calls) == 1  # once per tree and pass; no row for the major it cannot install


def test_one_file_that_supports_the_python_is_enough(mk):  # noqa: F811
    env = mk()
    _simple(env)
    _python(env)
    _bodies(env, "examplepkg", v1_1_0=_files(">=3.12", None))
    assert [r.target for r in env.run().rows] == ["1.1.0"]


def test_unreadable_python_is_did_not_run_for_every_package_of_the_tree(mk):  # noqa: F811
    env = mk()
    _simple(env, names=("examplepkg", "second"))
    calls = _python(env, InventoryFailed("python exited 1"))
    _bodies(env, "examplepkg", "second", v1_1_0=_files(">=3.9"))
    report = env.run()
    assert [r.status for r in report.rows] == [
        "did_not_run"
    ] * 2 and report.outcome == "did_not_run"
    assert "Python version: python exited 1" in report.rows[1].why
    assert env.lane.previews == [] and len(calls) == 1


def test_python_is_not_read_when_no_newer_release_asks_for_one(mk):  # noqa: F811
    env = mk()
    _simple(env)
    calls = _python(env)
    _bodies(env, "examplepkg", v0_9_0=_files(">=3.12"), v1_0_0=_files(">=3.12"), v1_1_0=_files("-"))
    assert [r.target for r in env.run().rows] == ["1.1.0"] and calls == []


def test_non_string_requires_python_fails_the_lookup(mk):  # noqa: F811
    env = mk()
    _simple(env)
    _python(env)
    _bodies(env, "examplepkg", v1_1_0=_files(5))
    assert [r.status for r in env.run().rows] == ["did_not_run"]


def test_a_transitive_fix_must_support_the_python_too(tmp_path):
    env = CveEnv(tmp_path, _cve_doc())
    env.pkg("examplelib", "1.0.0", {"1.0.0": OLD})
    env.pkg("examplecore", "2.0.0", None, direct=False)
    env.vuln("examplecore", "2.0.0", _fixed(GHSA, "examplecore", "2.0.1"))
    calls = _python(env)
    _bodies(env, "examplecore", v2_0_1=_files(">=3.12"), v2_0_2=_files(">=3.9"))
    (row,) = _rows(env.run(), "examplecore")
    assert row.target == "2.0.2" and len(calls) == 1


# ---- the read itself ----


def _read(res):
    return PIP_LANE.python_version(FakeRunner([
        (["id", "-u", "--", OWNER], None, Result(0, b"1001\n", b"")),
        (["test", "-x", PY], OWNER, Result(0, b"", b"")),
        ([PY, "-I", "-B", "-c", PYTHON_VERSION_SNIPPET], OWNER, res),
    ]), TREE)  # fmt: skip


def test_snippet_and_read_agree():
    out = subprocess.run([sys.executable, "-I", "-B", "-c", PYTHON_VERSION_SNIPPET],
                         capture_output=True, check=True).stdout  # fmt: skip
    assert _read(Result(0, out, b"")) == ".".join(map(str, sys.version_info[:3]))


@pytest.mark.parametrize(
    "res", [Result(1, b"3.11.2\n", b"boom"), Result(0, b"", b""), Result(0, b"3.11\n", b""),
            Result(-1, b"", b"timeout", True)])  # fmt: skip
def test_a_read_without_a_version_is_inventory_failed(res):
    with pytest.raises(InventoryFailed):
        _read(res)
