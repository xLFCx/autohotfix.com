# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import json

import pytest

from autohotfix.engine.decide import Change
from autohotfix.lanes.npm._manifest import (
    LockEntry,
    LockError,
    alias_refusal,
    lock_changes,
    lock_refusal,
    read_lock,
    real_package,
    sync_package_json,
)
from autohotfix.lanes.pins import PinSyncRefused

REG = "https://registry.npmjs.org/"


def pj(spec: str, section: str = "dependencies") -> str:
    return f'{{\n\t"name": "exampleapp",\n\t"{section}": {{\n\t\t"examplepkg":   "{spec}",\n\t\t"other": "^9.0.0"\n\t}}\n}}\n'


@pytest.mark.parametrize(
    ("old", "new", "want"),
    [
        ("^1.2.3", "1.3.0", "^1.3.0"),
        ("~1.2.3", "1.2.4", "~1.2.4"),
        ("1.2.3", "1.2.4", "1.2.4"),
        ("^1.2.3-beta.1", "1.2.3", "^1.2.3"),
    ],
)
def test_spec_styles_keep_every_other_byte(old, new, want):
    out = sync_package_json(pj(old), {"examplepkg": new})
    assert out == pj(want)


def test_other_sections_and_scoped_names():
    text = '{"devDependencies": {"@s/pkg": "~1.0.0"}}'
    assert (
        sync_package_json(text, {"@s/pkg": "1.0.1"}) == '{"devDependencies": {"@s/pkg": "~1.0.1"}}'
    )
    text = '{"optionalDependencies":{"a":"1.0.0"}}'
    assert sync_package_json(text, {"a": "2.0.0"}) == '{"optionalDependencies":{"a":"2.0.0"}}'


@pytest.mark.parametrize(
    "spec", [">=1.2.0", "*", "npm:other@1", "git+https://x.example/r.git", "1.x", "latest"]
)
def test_unsupported_specs_refused(spec):
    with pytest.raises(PinSyncRefused):
        sync_package_json(pj(spec), {"examplepkg": "1.2.4"})


def test_in_two_sections_refused():
    text = '{"dependencies": {"a": "1.0.0"}, "devDependencies": {"a": "1.0.0"}}'
    with pytest.raises(PinSyncRefused, match="more than one"):
        sync_package_json(text, {"a": "1.0.1"})


def test_peer_only_and_missing_refused():
    with pytest.raises(PinSyncRefused, match="not a direct dependency"):
        sync_package_json(pj("1.0.0", "peerDependencies"), {"examplepkg": "1.0.1"})
    with pytest.raises(PinSyncRefused, match="not a direct dependency"):
        sync_package_json(pj("1.0.0"), {"nothere": "1.0.1"})


def test_token_pair_twice_refused():
    text = '{"dependencies": {"a": "1.0.0"}, "peerDependencies": {"a": "1.0.0"}}'
    with pytest.raises(PinSyncRefused):
        sync_package_json(text, {"a": "1.0.1"})


def test_workspaces_refused():
    with pytest.raises(PinSyncRefused, match="workspaces"):
        sync_package_json('{"workspaces": ["p/*"], "dependencies": {"a": "1.0.0"}}', {"a": "1.0.1"})


@pytest.mark.parametrize("text", ["{", "[]", '"x"', "null"])
def test_bad_json_or_toplevel_refused(text):
    with pytest.raises(PinSyncRefused):
        sync_package_json(text, {"a": "1.0.1"})


@pytest.mark.parametrize("ver", ["^1.0.1", "1.0", "x", "", "1.0.1 ", "../1.0.1"])
def test_invalid_new_version_refused_before_edit(ver):
    with pytest.raises(PinSyncRefused):
        sync_package_json(pj("1.0.0"), {"examplepkg": ver})


@pytest.mark.parametrize("name", ["node_modules/examplepkg", "../x", "", "a/b/c", "@s"])
def test_invalid_name_refused(name):
    with pytest.raises(PinSyncRefused):
        sync_package_json(pj("1.0.0"), {name: "1.0.1"})


def test_result_is_original_with_only_specs_changed():
    text = pj("^1.2.3")
    out = sync_package_json(text, {"examplepkg": "1.9.0"})
    want = json.loads(text)
    want["dependencies"]["examplepkg"] = "^1.9.0"
    assert json.loads(out) == want


def lock(packages, version=3):
    return json.dumps({"lockfileVersion": version, "packages": packages})


def ent(version, resolved=None, **kw):
    d = {"version": version, **kw}
    if resolved is not None:
        d["resolved"] = resolved
    return d


def test_read_lock_basic():
    got = read_lock(
        lock(
            {
                "": {"name": "exampleapp"},
                "node_modules/a": ent("1.0.0", REG + "a/-/a-1.0.0.tgz"),
                "node_modules/l": {"resolved": "../l", "link": True},
            }
        )
    )
    assert got == {
        "node_modules/a": LockEntry("1.0.0", REG + "a/-/a-1.0.0.tgz", False),
        "node_modules/l": LockEntry("", "../l", True),
    }


@pytest.mark.parametrize(
    "text",
    [
        json.dumps({"lockfileVersion": 1, "dependencies": {}}),
        json.dumps({"lockfileVersion": 4, "packages": {}}),
        json.dumps({"lockfileVersion": 3}),
        json.dumps({"lockfileVersion": 3, "packages": []}),
        "{",
        "[]",
        lock({"node_modules/a": {"resolved": "x"}}),
        lock({"node_modules/a": "1.0.0"}),
        lock({"node_modules/a": ent(1)}),
        lock({"node_modules/../x": ent("1.0.0")}),
        lock({"node_modules/a/../b": ent("1.0.0")}),
        lock({"a": ent("1.0.0")}),
        lock({"node_modules/a": ent("1.0.0", 5)}),
        lock({"node_modules/a": ent("1.0.0", name=5)}),
    ],
)
def test_read_lock_errors(text):
    with pytest.raises(LockError):
        read_lock(text)


def test_add_change_remove_nested_and_two_paths():
    old = read_lock(
        lock(
            {
                "node_modules/b": ent("1.0.0"),
                "node_modules/a/node_modules/b": ent("1.0.0"),
                "node_modules/gone": ent("1.0.0"),
                "node_modules/same": ent("1.0.0"),
            }
        )
    )
    new = read_lock(
        lock(
            {
                "node_modules/b": ent("2.0.0"),
                "node_modules/a/node_modules/b": ent("1.1.0"),
                "node_modules/@s/new": ent("0.1.0"),
                "node_modules/same": ent("1.0.0"),
            }
        )
    )
    changes, removed = lock_changes(old, new)
    assert changes == (
        Change("node_modules/@s/new", None, "0.1.0"),
        Change("node_modules/a/node_modules/b", "1.0.0", "1.1.0"),
        Change("node_modules/b", "1.0.0", "2.0.0"),
    )
    assert removed == ("node_modules/gone",)


def test_lock_refusal():
    old = read_lock(lock({"node_modules/a": ent("1.0.0", REG + "a/-/a-1.0.0.tgz")}))
    ok = read_lock(lock({"node_modules/a": ent("1.1.0", REG + "a/-/a-1.1.0.tgz")}))
    assert lock_refusal(old, ok) is None
    git = read_lock(lock({"node_modules/a": ent("1.1.0", "git+ssh://x.example/a.git#abc")}))
    assert lock_refusal(old, git) == (
        "node_modules/a resolves outside the registry (git+ssh://x.example/a.git#abc)"
    )
    link = read_lock(lock({"node_modules/a": {"resolved": "../a", "link": True}}))
    assert lock_refusal(old, link) == "node_modules/a is a link (workspaces are not supported)"
    swap = read_lock(lock({"node_modules/a": ent("1.0.0", "https://evil.example/a.tgz")}))
    assert "node_modules/a resolves outside" in lock_refusal(old, swap)
    added = read_lock(
        lock(
            {
                "node_modules/a": ent("1.0.0", REG + "a/-/a-1.0.0.tgz"),
                "node_modules/n": ent("1.0.0", "file:x"),
            }
        )
    )
    assert "node_modules/n resolves outside" in lock_refusal(old, added)
    # an unchanged odd entry is not this change's business
    both = read_lock(lock({"node_modules/a": ent("1.0.0", "file:x")}))
    assert lock_refusal(both, both) is None
    # final review I2c (ledger T7): a touched non-link entry with no `resolved` is refused
    nores = read_lock(lock({"node_modules/a": ent("1.2.0")}))
    assert lock_refusal(old, nores) == "node_modules/a has no resolved URL in the new lock"
    # ... but an untouched one is not this change's business
    assert lock_refusal(nores, nores) is None


def test_lock_refusal_origin_change_is_refused():
    """Final review I2b: a touched entry whose `resolved` origin (scheme + host) differs from
    the old entry's is refused, naming the path and both origins."""
    mirror = read_lock(lock({"node_modules/a": ent("1.0.0", "https://npm.example.lan/a.tgz")}))
    moved = read_lock(lock({"node_modules/a": ent("1.1.0", REG + "a/-/a-1.1.0.tgz")}))
    why = lock_refusal(mirror, moved)
    assert why == (
        "node_modules/a changes origin (https://npm.example.lan -> https://registry.npmjs.org)"
    )
    same = read_lock(lock({"node_modules/a": ent("1.0.0", REG + "a/-/a-1.0.0.tgz")}))
    assert lock_refusal(same, moved) is None


def test_read_lock_keeps_an_alias_name():
    """An alias entry's `name` is kept; it does not change how entries compare."""
    got = read_lock(lock({"node_modules/a-cjs": ent("1.0.0", name="left-pad-example")}))
    assert got["node_modules/a-cjs"].name == "left-pad-example"
    assert got["node_modules/a-cjs"] == LockEntry("1.0.0", None, False)
    assert read_lock(lock({"node_modules/a": ent("1.0.0")}))["node_modules/a"].name is None


@pytest.mark.parametrize(
    "entry, real",
    [
        (LockEntry("1.0.0", REG + "a/-/a-1.0.0.tgz", False), "a"),
        (LockEntry("4.1.0", REG + "evil/-/evil-4.1.0.tgz", False, "evil"), "evil"),
        (LockEntry("1.0.0", REG + "@s/p/-/p-1.0.0.tgz", False, "@s/p"), "@s/p"),
        (LockEntry("1.0.0", REG + "@s%2fp/-/p-1.0.0.tgz", False, "@s/p"), "@s/p"),
    ],
)
def test_r4_real_package_of_an_entry(entry, real):
    """launch review r4: the registry facts are looked up for the alias's real package."""
    assert alias_refusal("node_modules/a", entry) is None
    assert real_package("node_modules/a", entry) == real


@pytest.mark.parametrize(
    "entry, why",
    [
        (LockEntry("1.0.0", REG + "evil.tgz", False, "evil"), "cannot tell the real package"),
        (LockEntry("1.0.0", REG + "evil/-/evil-1.0.0.tgz?x=1", False, "evil"),
         "cannot tell the real package"),
        (LockEntry("1.0.0", REG + "evil/-/evil-1.0.0.tgz", False, "lodash"),
         "the lock names lodash but resolves evil"),
        (LockEntry("1.0.0", REG + "evil/-/evil-1.0.0.tgz", False), "the lock names a but resolves evil"),
        (LockEntry("1.0.0", REG + "@s/p/-/p-2.0.0.tgz", False, "@s/p"), "resolves p-2.0.0.tgz"),
        (LockEntry("1.0.0", REG + "evil/-/evil-1.0.0.tgz", False, "Bad Name"),
         "cannot tell the real package"),
    ],
)  # fmt: skip
def test_r4_alias_refusals(entry, why):
    """launch review r4: refused (before any lookup) when the real package cannot be told, or
    the tarball is another package or version."""
    got = alias_refusal("node_modules/a", entry)
    assert got is not None and got.startswith("node_modules/a: ") and why in got, got
    old = {"node_modules/a": LockEntry("0.9.0", REG + "a/-/a-0.9.0.tgz", False, entry.name)}
    assert lock_refusal(old, {"node_modules/a": entry}) == got


_OLD = {"node_modules/examplepkg": LockEntry("0.9.0", REG + "examplepkg/-/examplepkg-0.9.0.tgz",
                                             False)}  # fmt: skip


@pytest.mark.parametrize(
    "resolved, name",
    [
        (REG + "evilpkg/-/evilpkg-1.0.0.tgz?x=1", None),
        (REG + "examplepkg/-/../../evilpkg/-/evilpkg-1.0.0.tgz", None),
        (REG + "examplepkg/../evilpkg/-/evilpkg-1.0.0.tgz", None),
        (REG + "examplepkg/%2e%2e/evilpkg/-/evilpkg-1.0.0.tgz", None),
        (REG + "examplepkg/-/examplepkg-1.0.0.tgz#x", None),
        (REG + "examplepkg/-/examplepkg-1.0.0.tgz?x=1", None),
        (REG + "%65xamplepkg/-/examplepkg-1.0.0.tgz", None),
        (REG + "examplepkg/-/examplepkg-1.0.0.tgz", "../x"),
        (REG + "evilpkg/-/evilpkg-1.0.0.tgz?a", "evilpkg"),
        (REG + "examplepkg.tgz", None),
    ],
)
def test_r4_fix1_only_the_canonical_registry_tarball_of_the_real_package_passes(resolved, name):
    """G1 fix round 1 (review PoC poc_npm.py): every touched entry, with or without `name`, must
    resolve to exactly `<registry><real>/-/<base>-<version>.tgz` (npm writes no other shape for
    a registry package). A query, fragment, dot segment or encoded byte is refused."""
    new = {"node_modules/examplepkg": LockEntry("1.0.0", resolved, False, name)}
    got = lock_refusal(_OLD, new)
    assert got is not None and got.startswith("node_modules/examplepkg"), got


@pytest.mark.parametrize(
    "path, entry",
    [
        ("node_modules/examplepkg", LockEntry("1.0.0", REG + "examplepkg/-/examplepkg-1.0.0.tgz",
                                              False)),
        ("node_modules/examplepkg", LockEntry("1.0.0", REG + "evilpkg/-/evilpkg-1.0.0.tgz",
                                              False, "evilpkg")),
        ("node_modules/@s/examplepkg", LockEntry("1.0.0", REG + "@s/examplepkg/-/examplepkg-1.0.0.tgz",
                                                 False)),
        ("node_modules/examplepkg", LockEntry("1.0.0", REG + "@s/evil/-/evil-1.0.0.tgz", False,
                                              "@s/evil")),
        ("node_modules/examplepkg", LockEntry("1.0.0", REG + "@s%2Fevil/-/evil-1.0.0.tgz", False,
                                              "@s/evil")),
        ("node_modules/examplepkg", LockEntry("1.0.0", REG + "@s%2fevil/-/evil-1.0.0.tgz", False,
                                              "@s/evil")),
    ],
)  # fmt: skip
def test_r4_fix1_canonical_tarballs_pass(path, entry):
    """The legitimate shapes from the PoC: plain, alias, scoped, scoped written with %2F."""
    if entry.name is None:
        base = path.rsplit("/", 1)[-1]
        real = path.split("node_modules/", 1)[1]
        old = {path: LockEntry("0.9.0", f"{REG}{real}/-/{base}-0.9.0.tgz", False)}
    else:
        base = entry.name.rsplit("/", 1)[-1]
        old = {path: LockEntry("0.9.0", f"{REG}{entry.name}/-/{base}-0.9.0.tgz", False,
                               entry.name)}  # fmt: skip
    assert lock_refusal(old, {path: entry}) is None


@pytest.mark.parametrize(
    "old_name, new_name, new_version",
    [("a", "evil", "1.0.0"), (None, "evil", "1.0.0"), ("evil", None, "1.0.0"),
     ("a", "evil", "2.0.0")],
)  # fmt: skip
def test_r4_fix2_a_swap_of_the_real_package_is_refused(old_name, new_name, new_version):
    """G1 fix round 1 (review PoC): the package a path really holds changing (an alias
    retargeted, same version or not) is refused, never a silent no-change: a different real
    package is a new package (decision 0006), not a version move decide can judge."""
    p = "node_modules/x"

    def ent(name, version):
        real = name or "x"
        return LockEntry(version, f"{REG}{real}/-/{real}-{version}.tgz", False, name)

    old, new = {p: ent(old_name, "1.0.0")}, {p: ent(new_name, new_version)}
    got = lock_refusal(old, new)
    assert got == f"{p} changes its real package ({old_name or 'x'} -> {new_name or 'x'})", got


_EVIL_V = "1.0.0/../../evil/-/evil-1.0.0"


@pytest.mark.parametrize(
    "version, resolved",
    [
        # the coordinator's case: the version smuggles a path, the URL is exactly `_canonical` of it
        (_EVIL_V, f"{REG}x/-/x-{_EVIL_V}.tgz"),
        ("1.0.0?x=1", f"{REG}x/-/x-1.0.0?x=1.tgz"),
        ("1.0.0#x", f"{REG}x/-/x-1.0.0#x.tgz"),
        ("1.0.0%2f..", f"{REG}x/-/x-1.0.0%2f...tgz"),
        ("1.0", f"{REG}x/-/x-1.0.tgz"),
        ("v1.0.0", f"{REG}x/-/x-v1.0.0.tgz"),
        ("", f"{REG}x/-/x-.tgz"),
    ],
)
def test_p27_g5_a_version_that_is_not_semver_or_holds_url_syntax_is_refused(version, resolved):
    """p27 G5 H (coordinator): the canonical-URL check builds the URL from the lock's own
    `version`, so a `version` carrying `/`, `?`, `#` or `%` (or anything that is not SemVer)
    makes a path-traversing URL "canonical". Refused before the URL is compared, with or
    without an alias name."""
    for name in (None, "x"):
        entry = LockEntry(version, resolved, False, name)
        got = alias_refusal("node_modules/x", entry)
        assert got is not None and got.startswith("node_modules/x: "), (version, name, got)
        assert "not a SemVer version" in got
        old = {"node_modules/x": LockEntry("0.9.0", REG + "x/-/x-0.9.0.tgz", False, name)}
        assert lock_refusal(old, {"node_modules/x": entry}) == got


def test_p27_g5_semver_prerelease_and_build_versions_still_pass():
    for v in ("1.0.0", "1.0.0-rc.1", "2.0.0-beta.3+exp.sha.5114f85"):
        entry = LockEntry(v, f"{REG}x/-/x-{v}.tgz", False)
        assert alias_refusal("node_modules/x", entry) is None, v
