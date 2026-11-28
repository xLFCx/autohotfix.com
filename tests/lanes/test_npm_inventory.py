# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm lane `direct_installed`: package.json names + the lock's hoisted versions (FakeRunner)."""

from __future__ import annotations

import json

import pytest

from autohotfix.config.model import Tree
from autohotfix.lanes.npm import NPM_LANE
from autohotfix.lanes.protocol import InventoryFailed
from autohotfix.target.runner import FakeRunner, Result

OWNER, PATH = "appowner", "/srv/exampleapp"
MAN, LOCK = f"{PATH}/package.json", f"{PATH}/package-lock.json"
TREE = Tree(PATH, "npm", OWNER, ("exampleapp.service",), "package.json", True)
PKG = json.dumps({"dependencies": {"ms": "^2.0.0", "@scope/pkg": "1.0.0"}}).encode()


def lock(extra=None, **top):
    pk = {
        "": {},
        "node_modules/ms": {"version": "2.1.3"},
        "node_modules/@scope/pkg": {"version": "1.0.0"},
        "node_modules/a": {"version": "5.0.0"},
        "node_modules/a/node_modules/ms": {"version": "1.0.0"},
        **(extra or {}),
    }
    return json.dumps({"lockfileVersion": 3, "packages": pk, **top}).encode()


def script(man=PKG, lk=None, stop=None):
    s = [
        (["id", "-u", "--", OWNER], None, Result(0, b"1001\n", b"")),
        (["cat", "--", MAN], OWNER, Result(0, man, b"")),
        (
            ["cat", "--", LOCK],
            OWNER,
            lk if isinstance(lk, Result) else Result(0, lock() if lk is None else lk, b""),
        ),
    ]
    return s[:stop] if stop else s


def run(entries, tree=TREE):
    r = FakeRunner(entries)
    return r, NPM_LANE.direct_installed(r, tree)


def test_only_hoisted_versions_of_the_direct_names():
    r, got = run(script())
    assert got == {"ms": "2.1.3", "@scope/pkg": "1.0.0"}
    r.assert_done()
    assert [c.argv[0] for c in r.calls if c.as_user is None] == ["id"]


def test_all_three_sections_and_a_name_without_a_lock_entry_is_skipped():
    pkg = json.dumps(
        {"devDependencies": {"a": "1"}, "optionalDependencies": {"gone": "1"}, "dependencies": {}}
    ).encode()
    _, got = run(script(man=pkg))
    assert got == {"a": "5.0.0"}


def test_lock_failures_are_inventory_failed():
    with pytest.raises(InventoryFailed, match="not valid JSON"):
        run(script(lk=b"{nope"))
    with pytest.raises(InventoryFailed, match="lockfileVersion"):
        run(script(lk=lock(lockfileVersion=1)))
    with pytest.raises(InventoryFailed, match="cat exited 1"):
        run(script(lk=Result(1, b"", b"no such file")))
    with pytest.raises(InventoryFailed):
        run(script(lk=Result(-1, b"", b"timeout", True)))
    with pytest.raises(InventoryFailed, match="larger than the cap"):
        run(script(lk=Result(0, b"x", b"", False, True)))


def test_manifest_failures_are_inventory_failed():
    with pytest.raises(InventoryFailed, match="not valid JSON"):
        run(script(man=b"{"))
    with pytest.raises(InventoryFailed, match="not an object"):
        run(script(man=b'{"dependencies": []}'))
    with pytest.raises(InventoryFailed, match="invalid name"):
        run(script(man=b'{"dependencies": {"../x": "1"}}'))
    with pytest.raises(InventoryFailed, match="root"):
        run([], Tree(PATH, "npm", "root", ("u.service",), "package.json", True))


def all_installed(lk, man=PKG):
    r = FakeRunner(script(man=man, lk=lk))
    got = NPM_LANE.installed_all(r, TREE)
    r.assert_done()
    return [(i.name, i.version, i.where, i.direct) for i in got]


def test_npm_installed_all_nested_paths():
    """Decision 0064 r1: nested and hoisted copies are separate entries; only top-level
    names in package.json are direct."""
    pkg = json.dumps({"dependencies": {"examplelib": "1"}}).encode()
    lk = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/examplelib": {"version": "1.0.0"},
                "node_modules/examplelib/node_modules/examplecore": {"version": "1.0.0"},
                "node_modules/examplecore": {"version": "2.0.0"},
                "node_modules/@scope/left-pad-example": {"version": "3.0.0"},
            },
        }
    ).encode()
    assert all_installed(lk, pkg) == [
        ("@scope/left-pad-example", "3.0.0", "node_modules/@scope/left-pad-example", False),
        ("examplecore", "2.0.0", "node_modules/examplecore", False),
        ("examplecore", "1.0.0", "node_modules/examplelib/node_modules/examplecore", False),
        ("examplelib", "1.0.0", "node_modules/examplelib", True),
    ]


def test_npm_installed_all_reports_an_alias_under_its_real_name():
    """Decision 0064 r1: an alias entry carries the real package in `name`; it is looked up
    under that name, and `where` stays the lock path. A non-alias entry is unchanged."""
    pkg = json.dumps({"dependencies": {"left-pad-example-cjs": "npm:left-pad-example@^1"}})
    lk = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/left-pad-example-cjs": {
                    "name": "left-pad-example",
                    "version": "1.0.0",
                },
                "node_modules/examplecore": {"version": "2.0.0"},
            },
        }
    ).encode()
    assert all_installed(lk, pkg.encode()) == [
        ("examplecore", "2.0.0", "node_modules/examplecore", False),
        ("left-pad-example", "1.0.0", "node_modules/left-pad-example-cjs", True),
    ]


def test_npm_installed_all_invalid_alias_name_fails():
    """Decision 0021: an alias `name` that does not normalise is InventoryFailed."""
    lk = lock({"node_modules/b": {"name": "../evil", "version": "1.0.0"}})
    with pytest.raises(InventoryFailed):
        all_installed(lk)


def test_npm_skips_root_and_links():
    """Decision 0064 r1: the root and `link: true` entries are not installed packages;
    an entry with no version is skipped."""
    lk = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"version": "9.9.9"},
                "node_modules/examplelib": {"version": "1.0.0"},
                "node_modules/examplecore": {"resolved": "../core", "link": True},
                "node_modules/left-pad-example": {"version": "", "resolved": "x"},
            },
        }
    ).encode()
    assert all_installed(lk) == [("examplelib", "1.0.0", "node_modules/examplelib", False)]


def test_npm_bad_name_raises():
    """Decision 0064 / 0021: a name that does not normalise is never skipped."""
    lk = json.dumps(
        {"lockfileVersion": 3, "packages": {"node_modules/bad name!": {"version": "1.0.0"}}}
    ).encode()
    with pytest.raises(InventoryFailed):
        all_installed(lk)
    with pytest.raises(InventoryFailed):
        NPM_LANE.installed_all(FakeRunner(script(lk=Result(1, b"", b"x"))), TREE)
