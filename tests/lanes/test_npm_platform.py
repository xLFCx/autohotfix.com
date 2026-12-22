# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm packages for another platform (decision 0020, amended): absent is right for them after an
install and after a rollback; a wrong version, or a package this host needs, still fails."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from autohotfix.engine.decide import Change
from autohotfix.lanes._snippets import NODE_PLATFORM_SNIPPET
from autohotfix.lanes.npm._platform import HostPlatform, left_out
from tests.lanes import test_npm_rollback as rb
from tests.lanes.test_npm_lane import (
    HOME,
    LOCK,
    MAN,
    OWNER,
    REG,
    FakeFetcher,
    do_apply,
    entry,
    fp,
    lock,
    ok,
    registry_body,
    step,
)
from tests.lanes.test_npm_lane import Script as LaneScript

GLIBC = HostPlatform("linux", "x64", "glibc")
MINE, OTHER = "node_modules/lib-linux", "node_modules/lib-darwin"


def the_lock(v: str) -> bytes:
    root = {"dependencies": {"examplepkg": "^1.2.0", "helper": "^2.0.0"}}
    pkgs = {
        "examplepkg": entry(v, optionalDependencies={"lib-linux": v, "lib-darwin": v}),
        "lib-linux": entry(v, optional=True, os=["linux"], cpu=["x64"]),
        "lib-darwin": entry(v, optional=True, os=["darwin"], cpu=["arm64"]),
        "helper": entry("2.0.0"),
    }
    doc = json.loads(lock(**pkgs))
    doc["packages"][""] |= root
    return json.dumps(doc, indent=2).encode() + b"\n"


OLD, NEW = the_lock("1.2.0"), the_lock("1.2.3")
PLATFORM = (["node", "-e", NODE_PLATFORM_SNIPPET], OWNER, ok(b'["linux","x64","glibc"]\n'))


@pytest.mark.parametrize(
    ("fields", "host", "out"),
    [
        ({"os": ["darwin"]}, GLIBC, True),
        ({"os": ["linux"]}, GLIBC, False),
        ({"os": ["!win32"]}, GLIBC, False),
        ({"os": ["!linux"]}, GLIBC, True),
        ({"cpu": ["arm64"]}, GLIBC, True),
        ({"cpu": "x64"}, GLIBC, False),
        ({"os": ["any"]}, GLIBC, False),
        ({"libc": ["musl"]}, GLIBC, True),
        ({"libc": ["musl"]}, HostPlatform("linux", "x64", None), False),  # not proven
        ({}, GLIBC, False),
    ],
)
def test_the_platform_rule(fields, host, out):
    p = {"": {"optionalDependencies": {"x": "1"}},
         "node_modules/x": {"version": "1.0.0", "optional": True} | fields}  # fmt: skip
    assert left_out(json.dumps({"packages": p}), host) == ({"node_modules/x"} if out else set())
    p["node_modules/x"].pop("optional")  # a required package is never excused
    assert left_out(json.dumps({"packages": p}), host) == set()


def test_what_only_an_excluded_build_needs_is_left_out_too():
    p = {
        "": {"dependencies": {"img": "1"}},
        "node_modules/img": {"version": "1.0.0", "optionalDependencies": {"img-wasm": "1"}},
        "node_modules/img-wasm": {"optional": True, "cpu": ["wasm32"],
                                  "dependencies": {"rt": "1", "shared": "1"}},
        "node_modules/rt": {"optional": True},
        "node_modules/shared": {"optional": True},
    }  # fmt: skip
    text = json.dumps({"packages": p})
    assert left_out(text, GLIBC) == {f"node_modules/{n}" for n in ("img-wasm", "rt", "shared")}
    p["node_modules/img"]["optionalDependencies"]["shared"] = "1"  # now this host needs it
    text = json.dumps({"packages": p})
    assert left_out(text, GLIBC) == {"node_modules/img-wasm", "node_modules/rt"}


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"packages": []}', '{"packages": {"": 1}}'])
def test_an_unreadable_lock_excuses_nothing(text):
    assert left_out(text, GLIBC) == frozenset()


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_platform_snippet_real():
    r = subprocess.run(
        [shutil.which("node"), "-e", NODE_PLATFORM_SNIPPET], capture_output=True, check=True
    )
    os_, cpu, libc = json.loads(r.stdout)
    assert os_ and cpu and libc in ("glibc", "musl", None)


# ------------------------------------------------------------------------------- rollback

CH = tuple(Change(p, "1.2.0", "1.2.3") for p in ("node_modules/examplepkg", MINE, OTHER))
PATHS = [c.name for c in CH]


def roll(got, platform=PLATFORM):
    read = (rb.versions_argv(PATHS), OWNER, ok(json.dumps(got).encode()))
    script = [rb.uid(), *rb.restore(MAN, rb.MAN_BAK, rb.PKG_OLD),
              *rb.restore(LOCK, rb.LOCK_BAK, OLD), rb.home(), rb.ci(), read]  # fmt: skip
    if None in got.values():
        script += [(["cat", "--", LOCK], OWNER, ok(OLD)), platform]
    out, r = rb.run(script, rb.mk_res(changes=CH, before={p: "1.2.0" for p in PATHS}))
    assert all(c.home == HOME for c in r.calls if c.argv[0] == "node")
    return out


def test_rollback_with_the_other_platforms_build_absent_is_proven():
    out = roll({PATHS[0]: "1.2.0", MINE: "1.2.0", OTHER: None})
    assert out.ok and out.all_checks_ran and "1 optional" in out.steps[-1].detail


def test_rollback_missing_this_hosts_build_is_not_ok():
    out = roll({PATHS[0]: "1.2.0", MINE: None, OTHER: None})
    assert not out.ok and MINE in rb.failed(out)[-1].detail
    assert OTHER not in rb.failed(out)[-1].detail


def test_rollback_with_a_wrong_version_of_the_other_build_is_not_ok():
    assert not roll({PATHS[0]: "1.2.0", MINE: "1.2.0", OTHER: "1.2.3"}).ok


def test_rollback_with_unreadable_platform_facts_excuses_nothing():
    bad = (PLATFORM[0], OWNER, ok(b"nonsense"))
    out = roll({PATHS[0]: "1.2.0", MINE: "1.2.0", OTHER: None}, bad)
    assert not out.ok and not out.all_checks_ran


# ------------------------------------------------------------------------------- install


def install(got):
    s = LaneScript(new_lock=NEW, old_lock=OLD, versions=got, paths=PATHS)
    s.insert_after("verify", "platform", PLATFORM)
    s.result("fp_before", fp(lk=OLD)).result("fp_after", fp(lk=OLD))
    failing = got[MINE] is None
    if failing:
        for k, e in (("r1", (["cp", "-p", "--", rb.MAN_BAK, MAN], OWNER, ok())),
                     ("r2", (["cat", "--", MAN], OWNER, ok(rb.PKG_OLD))),
                     ("r3", (["cp", "-p", "--", rb.LOCK_BAK, LOCK], OWNER, ok())),
                     ("r4", (["cat", "--", LOCK], OWNER, ok(OLD)))):  # fmt: skip
            s.insert_after(s.keys()[s.keys().index("root_drift") - 1], k, e)
    res, _ = do_apply(
        s, fetcher=FakeFetcher({REG + p.split("/")[-1]: registry_body("1.2.3") for p in PATHS})
    )
    return res


def test_install_with_the_other_platforms_build_absent_passes():
    res = install({PATHS[0]: "1.2.3", MINE: "1.2.3", OTHER: None})
    assert res.outcome == "passed" and res.all_checks_ran, res.steps
    assert "1 optional" in step(res, "verify_install").detail


def test_install_missing_this_hosts_build_fails():
    res = install({PATHS[0]: "1.2.3", MINE: None, OTHER: None})
    assert res.outcome == "failed" and MINE in step(res, "verify_install").detail
