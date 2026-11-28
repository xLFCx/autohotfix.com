# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip lane `direct_installed`: manifest names ∩ venv versions, read-only (FakeRunner)."""

from __future__ import annotations

import json

import pytest

from autohotfix.config.model import Tree
from autohotfix.lanes._snippets import FINGERPRINT_SNIPPET
from autohotfix.lanes.pip import PIP_LANE
from autohotfix.lanes.protocol import InventoryFailed
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

OWNER, PATH = "appowner", "/srv/exampleapp"
PY, MAN = f"{PATH}/venv/bin/python", f"{PATH}/requirements.txt"
SHA = "0" * 64
TREE = Tree(PATH, "pip", OWNER, ("exampleapp.service",), "requirements.txt", True)
INSTALLED = {"examplepkg": "1.0.0", "other": "2.1", "transitive": "3.0"}


def fp(installed=None):
    inst = INSTALLED if installed is None else installed
    body = {"manifest": [10, 1, SHA], "installed": sorted([k, v] for k, v in inst.items())}
    return Result(0, json.dumps(body).encode() + b"\n", b"")


def script(manifest=b"examplepkg==1.0.0\nother>=2\n", fingerprint=None, cat=None):
    s = [
        (["id", "-u", "--", OWNER], None, Result(0, b"1001\n", b"")),
        (["test", "-x", PY], OWNER, Result(0, b"", b"")),
        (
            [PY, "-I", "-B", "-c", FINGERPRINT_SNIPPET, MAN],
            OWNER,
            fp() if fingerprint is None else fingerprint,
        ),
    ]
    if cat is not False:
        s.append((["cat", "--", MAN], OWNER, Result(0, manifest, b"") if cat is None else cat))
    return s


def run(entries, tree=TREE):
    r = FakeRunner(entries)
    return r, PIP_LANE.direct_installed(r, tree)


def test_manifest_names_intersect_the_venv():
    r, got = run(script())
    assert got == {"examplepkg": "1.0.0", "other": "2.1"}
    r.assert_done()
    assert all(c.as_user in (None, OWNER) for c in r.calls)
    assert [c.argv[0] for c in r.calls if c.as_user is None] == ["id"]  # only the uid lookup


def test_names_are_normalised_and_unlisted_or_uninstalled_are_skipped():
    text = b"# c\n\nExample_Pkg[x]==1.0.0 ; python_version>'3'  # why\n--index-url https://x\nmissing==9\n"
    _, got = run(script(manifest=text, fingerprint=fp({"example-pkg": "1.0.0", "z": "1"})))
    assert got == {"example-pkg": "1.0.0"}


@pytest.mark.parametrize("line", ["-r base.txt", "--requirement=base.txt", "-c c.txt"])
def test_include_line_fails(line):
    with pytest.raises(InventoryFailed, match="manifest includes another file: " + line[:2]):
        run(script(manifest=f"examplepkg==1\n{line}\n".encode()))


@pytest.mark.parametrize(
    "line",
    [
        "-e .",
        "-e git+https://example.invalid/x.git#egg=x",
        "--editable=.",
        "--unknown-flag",
        "--pre=1",
    ],
)
def test_editable_and_unknown_option_lines_fail(line):
    with pytest.raises(InventoryFailed, match="manifest line not understood: " + line[:4]):
        run(script(manifest=f"examplepkg==1.0.0\n{line}\n".encode()))


@pytest.mark.parametrize(
    "line",
    [
        "--index-url https://example.invalid/simple",
        "--pre",
        "-i=https://example.invalid/s",
        "--extra-index-url=https://example.invalid/s",
        "--only-binary :all:",
        "--require-hashes",
    ],
)
def test_known_option_lines_are_skipped(line):
    _, got = run(script(manifest=f"{line}\nexamplepkg==1.0.0\n".encode()))
    assert got == {"examplepkg": "1.0.0"}


def test_unreadable_requirement_line_fails():
    with pytest.raises(InventoryFailed, match="not understood"):
        run(script(manifest=b"git+https://git.example.lan/x.git\n"))


@pytest.mark.parametrize(
    "bad",
    [
        Result(-1, b"", b"timeout", True),
        Result(0, b"x" * 5, b"", False, True),
        Result(1, b"", b"boom"),
        Result(0, b"not json\n", b""),
    ],
)
def test_fingerprint_failures_are_inventory_failed(bad):
    with pytest.raises(InventoryFailed):
        run(script(fingerprint=bad, cat=False))


def test_manifest_read_failures_are_inventory_failed():
    with pytest.raises(InventoryFailed, match="cat exited 1"):
        run(script(cat=Result(1, b"", b"no such file")))
    with pytest.raises(InventoryFailed, match="UTF-8"):
        run(script(manifest=b"\xff\xfe"))


def test_unreachable_and_no_venv_and_root_owner():
    with pytest.raises(InventoryFailed, match="unreachable"):
        run(
            [
                (["id", "-u", "--", OWNER], None, Result(0, b"1001\n", b"")),
                (["test", "-x", PY], OWNER, TargetUnreachable("app1", "ssh: timed out")),
            ]
        )
    with pytest.raises(InventoryFailed, match="no venv"):
        run(
            [
                (["id", "-u", "--", OWNER], None, Result(0, b"1001\n", b"")),
                (["test", "-x", PY], OWNER, Result(1, b"", b"")),
                (["test", "-x", f"{PATH}/.venv/bin/python"], OWNER, Result(1, b"", b"")),
            ]
        )
    root = Tree(PATH, "pip", "root", ("u.service",), "requirements.txt", True)
    with pytest.raises(InventoryFailed, match="root"):
        run([], root)


def test_pip_installed_all_lists_venv_and_marks_direct():
    """Decision 0064 r1: every installed package, direct only when the manifest names it."""
    r = FakeRunner(script())
    got = PIP_LANE.installed_all(r, TREE)
    r.assert_done()
    assert [(i.name, i.version, i.where, i.direct) for i in got] == [
        ("examplepkg", "1.0.0", "", True),
        ("other", "2.1", "", True),
        ("transitive", "3.0", "", False),
    ]


def test_pip_installed_all_read_failure_raises():
    """Decision 0064 / 0021: a read that could not complete is never an empty list."""
    with pytest.raises(InventoryFailed):
        PIP_LANE.installed_all(FakeRunner(script(cat=Result(1, b"", b"boom"))), TREE)
    with pytest.raises(InventoryFailed):
        PIP_LANE.installed_all(
            FakeRunner(script(fingerprint=Result(1, b"", b"x"), cat=False)), TREE
        )
