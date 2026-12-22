# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm lane: write-free preview in a temp dir (0015), apply with backups (0014), npm ci as
the owner (0012), version re-read (0020) and the three outcomes (0021). FakeRunner only."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import subprocess
from datetime import UTC, datetime

import pytest

from autohotfix.engine.decide import Change, Decision, Row, Waivers
from autohotfix.lanes._snippets import NODE_FINGERPRINT_SNIPPET, NODE_VERSIONS_SNIPPET
from autohotfix.lanes.npm import NPM_LANE, apply_npm, preview_npm
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.target.runner import FakeRunner, Result

OWNER = "appowner"
HOME = "/srv/appowner-home"
TREE = "/srv/exampleapp"
TMP = "/tmp/tmp.AbC123xyz"
TAG = "run-7"
NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
REG = "https://registry.npmjs.org/"

MAN = f"{TREE}/package.json"
LOCK = f"{TREE}/package-lock.json"
HIDDEN = f"{TREE}/node_modules/.package-lock.json"
MAN_BAK = f"{MAN}.bak.20261123-{TAG}"
LOCK_BAK = f"{LOCK}.bak.20261123-{TAG}"
MARKER = f"{TREE}/.autohotfix-marker-{TAG}"

PKG_OLD = b'{\n  "name": "exampleapp",\n  "dependencies": {\n    "examplepkg": "^1.2.0"\n  }\n}\n'
PKG_NEW = b'{\n  "name": "exampleapp",\n  "dependencies": {\n    "examplepkg": "^1.2.3"\n  }\n}\n'


_DEFAULT_TGZ = "{reg}{pkg}/-/{base}-{version}.tgz"


def entry(version, name=None, **kw):
    """`resolved` defaults to the registry tarball of the package at the path `lock` puts it
    under (`name` overrides that package), as npm writes it (launch review r4 checks it)."""
    e = {"version": version, "resolved": ("tgz", name)}
    e.update(kw)
    return e


def lock(**pkgs) -> bytes:
    packages = {"": {"name": "exampleapp"}}
    for k, v in pkgs.items():
        path = "node_modules/" + k.replace("__", "/node_modules/")
        if isinstance(v, dict) and isinstance(v.get("resolved"), tuple):
            pkg = v["resolved"][1] or path.rsplit("node_modules/", 1)[-1]
            base = pkg.rsplit("/", 1)[-1]
            url = _DEFAULT_TGZ.format(reg=REG, pkg=pkg, base=base, version=v["version"])
            v = v | {"resolved": url}
        packages[path] = v
    return json.dumps({"lockfileVersion": 3, "packages": packages}, indent=2).encode() + b"\n"


LOCK_OLD = lock(examplepkg=entry("1.2.0"), helper=entry("2.0.0"))
LOCK_NEW = lock(examplepkg=entry("1.2.3"), helper=entry("2.0.0"))


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


HIDDEN_SHA = sha(b"hidden lock")


def ok(stdout=b"", rc=0, stderr=b""):
    return Result(rc, stdout, stderr)


def fp(pkg=PKG_OLD, lk=LOCK_OLD, hidden=HIDDEN_SHA):
    return ok(json.dumps([sha(pkg), sha(lk), hidden]).encode() + b"\n")


TIMED_OUT = Result(-1, b"", b"timeout", True)


# ---- argv builders --------------------------------------------------------------------


def fingerprint_argv():
    return ["node", "-e", NODE_FINGERPRINT_SNIPPET, MAN, LOCK, HIDDEN]


# final review I3: every npm call of the preview keeps its cache and logs in the temp dir
TMP_DIRS = ["--cache", f"{TMP}/cache", "--logs-dir", f"{TMP}/logs", "--logs-max=0"]


DATE_ONLY = [REG + "examplepkg"]  # the target's publish time; no changed entry was looked up
BEFORE = ("--before=2026-11-20T09:30:00.001Z",)  # 1 ms after `registry_body`'s release (0001)


def resolve_argv(dated=BEFORE):
    return [
        "npm", "install", "--prefix", TMP, "--package-lock-only", "--ignore-scripts",
        "--no-audit", "--no-fund", "--no-update-notifier", *TMP_DIRS, *dated,
    ]  # fmt: skip


def ls_argv(preview=False):
    return ["npm", "ls", "--all", "--json", "--prefix", TREE, *(TMP_DIRS if preview else ())]


NPMRC = f"{TREE}/.npmrc"


def ci_argv():
    return ["npm", "ci", "--prefix", TREE, "--no-audit", "--no-fund", "--no-update-notifier"]


def versions_argv(paths):
    return ["node", "-e", NODE_VERSIONS_SNIPPET, TREE, json.dumps(sorted(paths))]


def registry_body(version, published="2026-11-20T09:30:00Z", deprecated=None):
    v = {} if deprecated is None else {"deprecated": deprecated}
    return {"versions": {version: v}, "time": {version: published}}


class FakeFetcher:
    def __init__(self, responses=None):
        self.responses = responses or {}
        self.calls = []

    def get_json(self, u, timeout):
        self.calls.append(u)
        r = self.responses[u]
        if isinstance(r, Exception):
            raise r
        return copy.deepcopy(r)


def good_fetcher(**extra):
    resp = {REG + "examplepkg": registry_body("1.2.3")}
    resp.update({REG + k: v for k, v in extra.items()})
    return FakeFetcher(resp)


PASSWD = f"{OWNER}:x:1001:1001::{HOME}:/bin/sh\n".encode()


class Script:
    """The happy apply sequence by step key; preview is the prefix up to `fp_after`."""

    def __init__(self, new_lock=LOCK_NEW, versions=None, paths=("node_modules/examplepkg",),
                 old_lock=LOCK_OLD):  # fmt: skip
        vers = {"node_modules/examplepkg": "1.2.3"} if versions is None else versions
        self.items: list[tuple[str, tuple]] = [
            ("uid", (["id", "-u", "--", OWNER], None, ok(b"1001\n"))),
            ("home", (["getent", "passwd", "--", OWNER], None, ok(PASSWD))),
            ("fp_before", (fingerprint_argv(), OWNER, fp())),
            ("mktemp", (["mktemp", "-d"], OWNER, ok(TMP.encode() + b"\n"))),
            ("temp_copy", (["cp", "-p", "--", MAN, LOCK, TMP], OWNER, ok())),
            ("npmrc_check", (["test", "-e", NPMRC], OWNER, ok(rc=1))),
            ("temp_read", (["cat", "--", f"{TMP}/package.json"], OWNER, ok(PKG_OLD))),
            ("temp_lock_old", (["cat", "--", f"{TMP}/package-lock.json"], OWNER, ok(old_lock))),
            ("temp_write", (["tee", "--", f"{TMP}/package.json"], OWNER, ok(PKG_NEW), PKG_NEW)),
            ("resolve", (resolve_argv(), OWNER, ok())),
            ("temp_lock_new", (["cat", "--", f"{TMP}/package-lock.json"], OWNER, ok(new_lock))),
            ("ls_before", (ls_argv(preview=True), OWNER, ok(b"{}"))),
            ("rm_tmp", (["rm", "-rf", "--", TMP], OWNER, ok())),
            ("fp_after", (fingerprint_argv(), OWNER, fp())),
            ("bak_check_man", (["test", "-e", MAN_BAK], OWNER, ok(rc=1))),
            ("bak_check_lock", (["test", "-e", LOCK_BAK], OWNER, ok(rc=1))),
            ("bak_man", (["cp", "-p", "--", MAN, MAN_BAK], OWNER, ok())),
            ("bak_man_verify", (["cat", "--", MAN_BAK], OWNER, ok(PKG_OLD))),
            ("bak_lock", (["cp", "-p", "--", LOCK, LOCK_BAK], OWNER, ok())),
            ("bak_lock_verify", (["cat", "--", LOCK_BAK], OWNER, ok(old_lock))),
            ("marker", (["touch", "--", MARKER], OWNER, ok())),
            ("write_man", (["tee", "--", MAN], OWNER, ok(PKG_NEW), PKG_NEW)),
            ("write_lock", (["tee", "--", LOCK], OWNER, ok(new_lock), new_lock)),
            ("reread_man", (["cat", "--", MAN], OWNER, ok(PKG_NEW))),
            ("reread_lock", (["cat", "--", LOCK], OWNER, ok(new_lock))),
            ("install", (ci_argv(), OWNER, ok())),
            ("verify", (versions_argv(paths), OWNER, ok(json.dumps(vers).encode()))),
            ("ls_after", (ls_argv(), OWNER, ok(b"{}"))),
            (
                "root_drift",
                (["find", TREE, "-xdev", "-newer", MARKER, "-user", "root", "-print0"], None, ok()),
            ),
            ("marker_cleanup", (["rm", "-f", "--", MARKER], OWNER, ok())),
        ]

    def keys(self):
        return [k for k, _ in self.items]

    def set(self, key, e):
        self.items = [(k, e if k == key else old) for k, old in self.items]
        return self

    def result(self, key, res):
        e = dict(self.items)[key]
        return self.set(key, (e[0], e[1], res, *e[3:]))

    def resolve_fails(self, res):
        """npm fails with the date and without it (0001)."""
        self.result("resolve", res).drop("temp_lock_new", "ls_before")
        return self.insert_after("resolve", "resolve_again", (resolve_argv(()), OWNER, res))

    def drop(self, *keys):
        self.items = [(k, e) for k, e in self.items if k not in keys]
        return self

    def stop_after(self, key):
        self.items = self.items[: self.keys().index(key) + 1]
        return self

    def insert_after(self, key, new_key, e):
        self.items.insert(self.keys().index(key) + 1, (new_key, e))
        return self

    def preview_only(self):
        return self.stop_after("fp_after")

    def runner(self):
        return FakeRunner([e for _, e in self.items])


def mk_tree(path=TREE, manifest="package.json"):
    from autohotfix.config.model import Tree

    return Tree(path, "npm", OWNER, ("exampleapp.service",), manifest, True)


def mk_row(named=(("examplepkg", "1.2.3"),)):
    return Row("app1", TREE, named)


def do_preview(s, fetcher=None, row=None, waivers=None):
    r = s.runner()
    res = preview_npm(
        r, mk_tree(), row or mk_row(), fetcher or good_fetcher(), NOW, 24, waivers or Waivers()
    )
    r.assert_done()
    return res, r


def do_apply(s, fetcher=None, row=None):
    r = s.runner()
    res = apply_npm(
        r, mk_tree(), row or mk_row(), fetcher or good_fetcher(), NOW, 24, Waivers(), TAG
    )
    r.assert_done()
    return res, r


def step(res: LaneResult, name: str) -> Step:
    found = [s for s in res.steps if s.name == name]
    assert found, f"no step {name!r} in {[s.name for s in res.steps]}"
    return found[-1]


def names(r):
    return [c.argv[:2] for c in r.calls]


# ---------------------------------------------------------------------------- preview


def test_happy_preview_exact_argv_cleanup_then_fingerprints_unchanged():
    """0015: resolution runs in a temp copy with --package-lock-only --ignore-scripts; the
    temp dir is removed, then the real files are proven unchanged."""
    s = Script().preview_only()
    res, r = do_preview(s)
    assert res.outcome == "passed" and res.all_checks_ran is True
    assert res.decision is not None and res.decision.verdict == "apply"
    assert res.decision.changes == (Change("node_modules/examplepkg", "1.2.0", "1.2.3"),)
    argvs = [c.argv for c in r.calls]
    assert resolve_argv() in argvs
    # cleanup comes after the resolve and before the second fingerprint
    assert argvs.index(["rm", "-rf", "--", TMP]) == len(argvs) - 2
    assert argvs[-1] == fingerprint_argv()
    assert step(res, "fingerprint_after").ok
    assert step(res, "temp_cleanup").ok
    # nothing in the tree was written: the only tee targets the temp dir
    tees = [c.argv for c in r.calls if c.argv[0] in ("tee", "cp", "mv", "rm")]
    assert all(TMP in " ".join(a) for a in tees), tees
    resolve = next(c for c in r.calls if c.argv[:2] == ["npm", "install"])
    assert resolve.timeout == 600 and resolve.home == HOME and resolve.as_user == OWNER
    for c in r.calls:
        if c.argv[0] in ("npm", "node"):
            assert c.home == HOME and c.as_user == OWNER, c
    assert res.backups == () and res.install_sent is False


def test_hidden_lockfile_changed_during_preview_is_failed():
    """0015: a preview that changed node_modules/.package-lock.json is a failure."""
    s = Script().preview_only().result("fp_after", fp(hidden=sha(b"changed")))
    res, _ = do_preview(s)
    assert res.outcome == "failed"
    assert step(res, "fingerprint_after").ok is False
    assert "preview changed the target" in step(res, "fingerprint_after").detail


def test_hidden_lockfile_absent_is_none_and_stable():
    s = Script().preview_only()
    s.result("fp_before", fp(hidden=None)).result("fp_after", fp(hidden=None))
    res, _ = do_preview(s)
    assert res.outcome == "passed"


@pytest.mark.parametrize("out", [b"/tmp/../etc\n", b"/var/tmp/tmp.abcdef\n", b"", b"/tmp/tmp.ab\n"])
def test_invalid_mktemp_output_is_did_not_run_and_no_rm(out):
    s = Script().stop_after("mktemp").result("mktemp", ok(out))
    s.items.append(("fp_after", (fingerprint_argv(), OWNER, fp())))
    res, r = do_preview(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert not any(c.argv[0] == "rm" for c in r.calls)
    assert step(res, "mktemp").ok is False


def test_eresolve_is_hold_blocked_by_first_eresolve_line():
    """0009: npm refuses to resolve because of another package's range."""
    err = b"npm warn something\nnpm error code ERESOLVE\nnpm error ERESOLVE unable to resolve\n"
    s = Script().preview_only().resolve_fails(ok(rc=1, stderr=err))
    res, r = do_preview(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision is not None and res.decision.verdict == "held_upstream"  # decision 0081
    assert res.decision.reason == "blocked by npm error code ERESOLVE"
    assert ["rm", "-rf", "--", TMP] in [c.argv for c in r.calls]


def test_eresolve_reason_prefers_the_could_not_resolve_line_bounded():
    """Final review M4: the hold reason names the blocking package when npm says so."""
    long = "x" * 1000
    err = (
        b"npm error code ERESOLVE\nnpm error ERESOLVE unable to resolve dependency tree\n"
        b"npm error While resolving: exampleapp@1.0.0\n"
        b'npm error Could not resolve dependency: peer examplepkg@"^1.0.0" from other@2.0.0 '
        + long.encode()
        + b"\n"
    )
    s = Script().preview_only().resolve_fails(ok(rc=1, stderr=err))
    res, _ = do_preview(s)
    assert res.decision is not None and res.decision.verdict == "held_upstream"  # decision 0081
    reason = res.decision.reason
    assert 'Could not resolve dependency: peer examplepkg@"^1.0.0" from other@2.0.0' in reason
    assert len(reason) <= 300


def test_eresolve_reason_falls_back_to_while_resolving():
    err = b"npm error code ERESOLVE\nnpm error While resolving: exampleapp@1.0.0\n"
    s = Script().preview_only().resolve_fails(ok(rc=1, stderr=err))
    res, _ = do_preview(s)
    assert res.decision.reason == "blocked by npm error While resolving: exampleapp@1.0.0"


def test_preview_npm_calls_keep_cache_and_logs_out_of_home():
    """Final review I3 / 0015: an owner whose home is the tree must not get npm's cache or
    logs written by a write-free preview: every npm call of the preview names temp dirs."""
    res, r = do_preview(Script().preview_only())
    assert res.outcome == "passed"
    npm = [c.argv for c in r.calls if c.argv[0] == "npm"]
    assert len(npm) == 2
    for argv in npm:
        assert [a for a in argv if a not in BEFORE][-5:] == TMP_DIRS, argv


def test_tree_npmrc_is_copied_into_the_temp_dir_as_the_owner():
    """Final review I2a: npm resolves with the tree's own .npmrc (registry, auth)."""
    s = Script().preview_only().result("npmrc_check", ok())
    s.insert_after("npmrc_check", "npmrc_copy", (["cp", "-p", "--", NPMRC, TMP], OWNER, ok()))
    res, _ = do_preview(s)
    assert res.outcome == "passed" and step(res, "npmrc").ok


@pytest.mark.parametrize("which", ["check", "copy"])
def test_npmrc_check_or_copy_failure_is_did_not_run_and_temp_removed(which):
    s = Script().preview_only()
    if which == "check":
        s.result("npmrc_check", ok(rc=2))
    else:
        s.result("npmrc_check", ok())
        s.insert_after("npmrc_check", "npmrc_copy", (["cp", "-p", "--", NPMRC, TMP], OWNER, ok(rc=1)))  # fmt: skip
    keep = s.keys().index("npmrc_copy" if which == "copy" else "npmrc_check")
    s.items = s.items[: keep + 1] + [i for i in s.items if i[0] in ("rm_tmp", "fp_after")]
    res, r = do_preview(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert ["rm", "-rf", "--", TMP] in [c.argv for c in r.calls]
    assert not any(c.argv[:2] == ["npm", "install"] for c in r.calls)


def test_other_resolve_failure_is_did_not_run_and_temp_removed():
    s = Script().preview_only().resolve_fails(ok(rc=1, stderr=b"npm error E404\n"))
    res, r = do_preview(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert ["rm", "-rf", "--", TMP] in [c.argv for c in r.calls]


def test_lock_entry_outside_registry_is_refused_naming_the_path():
    """Review focus 2: a git/tarball resolution is refused before any write."""
    bad = lock(examplepkg=entry("1.2.3", resolved="git+ssh://git@git.example.lan/x.git"), helper=entry("2.0.0"))  # fmt: skip
    s = Script(new_lock=bad).preview_only()
    s.drop("ls_before")
    f = good_fetcher()
    res, r = do_preview(s, fetcher=f)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision.verdict == "refuse"
    assert "node_modules/examplepkg resolves outside the registry" in res.decision.reason
    assert f.calls == DATE_ONLY
    assert ["rm", "-rf", "--", TMP] in [c.argv for c in r.calls]


def test_link_entry_refused_before_lock_changes_and_decide():
    """Ruling 2: lock_refusal runs first. A link's version is "", which decide would call
    unparseable (did_not_run); the refusal proves the order."""
    linked = lock(examplepkg=entry("1.2.3"), helper={"link": True, "resolved": "../helper"})
    s = Script(new_lock=linked).preview_only().drop("ls_before")
    f = good_fetcher()
    res, _ = do_preview(s, fetcher=f)
    assert res.decision.verdict == "refuse"
    assert res.decision.reason == "node_modules/helper is a link (workspaces are not supported)"
    assert f.calls == DATE_ONLY


def test_nested_major_at_a_non_named_path_is_refused():
    """0008: a path the row did not name moving a major is refused."""
    new = lock(examplepkg=entry("1.2.3"), helper=entry("3.0.0"))
    s = Script(new_lock=new).preview_only().drop("ls_before")
    f = good_fetcher(helper=registry_body("3.0.0"))
    res, _ = do_preview(s, fetcher=f)
    assert res.decision.verdict == "refuse"
    assert res.decision.reason == "nested major node_modules/helper"
    assert REG + "helper" in f.calls


def test_two_paths_same_package_judged_separately():
    """Review focus 3: each lock path is judged on its own. The hoisted path moves to the
    named target while a nested copy of a package of the same name stays untouched, so the
    nested copy is no change at all (and never a nested major)."""
    old = lock(examplepkg=entry("1.2.0"), helper=entry("2.0.0"), examplepkg__helper=entry("1.0.0"))
    new = lock(examplepkg=entry("1.2.3"), helper=entry("2.0.0"), examplepkg__helper=entry("1.0.0"))
    s = Script(new_lock=new).preview_only()
    s.result("temp_lock_old", ok(old))
    res, _ = do_preview(s)
    assert res.decision.verdict == "apply"
    assert [c.name for c in res.decision.changes] == ["node_modules/examplepkg"]


def test_manifest_sync_refused_is_refuse_and_temp_removed():
    s = Script().preview_only().result("temp_read", ok(b'{"dependencies": {"examplepkg": "*"}}'))
    s.drop("temp_write", "resolve", "temp_lock_new", "ls_before")
    res, r = do_preview(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision.verdict == "refuse"
    assert res.decision.reason.startswith("manifest: ")
    assert ["rm", "-rf", "--", TMP] in [c.argv for c in r.calls]


def test_unexpected_exception_removes_temp_and_is_did_not_run():
    s = Script().preview_only().drop("resolve", "temp_lock_new", "ls_before")
    f = FakeFetcher({REG + "examplepkg": RuntimeError("boom")})
    res, r = do_preview(s, fetcher=f)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert step(res, "unexpected_error").detail.startswith("RuntimeError")
    assert ["rm", "-rf", "--", TMP] in [c.argv for c in r.calls]


def test_temp_cleanup_failure_never_turns_hold_into_pass_nor_changes_category():
    err = b"npm error code ERESOLVE\n"
    s = Script().preview_only().resolve_fails(ok(rc=1, stderr=err))
    s.result("rm_tmp", ok(rc=1))
    res, _ = do_preview(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision.verdict == "held_upstream"  # decision 0081
    assert step(res, "temp_cleanup").ok is False
    s = Script().preview_only().result("rm_tmp", ok(rc=1))
    res, _ = do_preview(s)
    assert res.outcome == "passed" and step(res, "temp_cleanup").ok is False


@pytest.mark.parametrize("line", [b"appowner:x:1:1:::/bin/sh\n", b"appowner:x:1:1::home:/bin/sh\n"])
def test_owner_without_usable_home_is_did_not_run(line):
    s = Script().stop_after("home").result("home", ok(line))
    res, _ = do_preview(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert step(res, "home").detail == "owner has no usable home for npm"


def test_npm_ls_baseline_bad_rc_is_did_not_run():
    s = Script().preview_only().result("ls_before", ok(rc=2))
    res, _ = do_preview(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False


def test_registry_deprecated_target_is_refused():
    """0003: a deprecated npm version counts as yanked."""
    s = Script().preview_only().drop("ls_before")
    f = FakeFetcher({REG + "examplepkg": registry_body("1.2.3", deprecated="use 1.2.4")})
    res, _ = do_preview(s, fetcher=f)
    assert res.decision.verdict == "refuse" and "yanked" in res.decision.reason


# ---------------------------------------------------------------------------- apply


def test_apply_happy_path_backups_in_place_writes_ci_versions_match():
    res, r = do_apply(Script())
    assert res.outcome == "passed" and res.all_checks_ran is True, res.steps
    assert res.backups == (MAN_BAK, LOCK_BAK)
    assert res.install_sent is True
    assert res.before == {"node_modules/examplepkg": "1.2.0"}
    assert res.after == {"node_modules/examplepkg": "1.2.3"}
    assert res.manifest_restored is None
    assert all(st.ok for st in res.steps), res.steps
    ci = next(c for c in r.calls if c.argv[:2] == ["npm", "ci"])
    assert ci.timeout == 900 and ci.home == HOME and ci.as_user == OWNER
    # in place: the live files are written with tee, never cp/mv over them
    assert not any(c.argv[0] in ("cp", "mv") and c.argv[-1] in (MAN, LOCK) for c in r.calls)
    assert [c.as_user for c in r.calls].count(None) == 3  # id, getent, find


def test_apply_snippet_shows_old_version_is_failed_and_manifests_restored():
    s = Script(versions={"node_modules/examplepkg": "1.2.0"})
    s.insert_after("ls_after", "r1", (["cp", "-p", "--", MAN_BAK, MAN], OWNER, ok()))
    s.insert_after("r1", "r2", (["cat", "--", MAN], OWNER, ok(PKG_OLD)))
    s.insert_after("r2", "r3", (["cp", "-p", "--", LOCK_BAK, LOCK], OWNER, ok()))
    s.insert_after("r3", "r4", (["cat", "--", LOCK], OWNER, ok(LOCK_OLD)))
    res, _ = do_apply(s)
    assert res.outcome == "failed" and res.all_checks_ran is True
    assert step(res, "verify_install").ok is False
    assert res.manifest_restored is True
    assert res.after == {"node_modules/examplepkg": "1.2.0"}


def _restore_entries(s, after):
    s.insert_after(after, "r1", (["cp", "-p", "--", MAN_BAK, MAN], OWNER, ok()))
    s.insert_after("r1", "r2", (["cat", "--", MAN], OWNER, ok(PKG_OLD)))
    s.insert_after("r2", "r3", (["cp", "-p", "--", LOCK_BAK, LOCK], OWNER, ok()))
    s.insert_after("r3", "r4", (["cat", "--", LOCK], OWNER, ok(LOCK_OLD)))
    return s


def test_apply_new_npm_ls_problem_is_failed():
    s = Script().result("ls_after", ok(b'{"problems": ["missing: x@1, required by y"]}', rc=1))
    _restore_entries(s, "ls_after")
    res, _ = do_apply(s)
    assert res.outcome == "failed"
    assert step(res, "dependency_check").ok is False
    assert "missing: x@1" in step(res, "dependency_check").detail


def test_apply_existing_npm_ls_problem_is_not_new():
    p = b'{"problems": ["invalid: z@1"]}'
    s = Script().result("ls_before", ok(p, rc=1)).result("ls_after", ok(p, rc=1))
    res, _ = do_apply(s)
    assert res.outcome == "passed", res.steps


def test_apply_npm_ci_timeout_is_failed_with_install_sent():
    s = Script().result("install", TIMED_OUT)
    _restore_entries(s, "ls_after")
    res, _ = do_apply(s)
    assert res.outcome == "failed"
    assert res.install_sent is True
    assert step(res, "install").ok is False


def test_apply_removed_path_must_be_absent():
    new = lock(examplepkg=entry("1.2.3"))
    paths = ("node_modules/examplepkg", "node_modules/helper")
    vers = {"node_modules/examplepkg": "1.2.3", "node_modules/helper": "2.0.0"}
    s = _restore_entries(Script(new_lock=new, versions=vers, paths=paths), "ls_after")
    res, _ = do_apply(s)
    assert res.outcome == "failed"
    assert "node_modules/helper" in step(res, "verify_install").detail
    assert res.before == {"node_modules/examplepkg": "1.2.0", "node_modules/helper": "2.0.0"}


def test_apply_backup_exists_is_did_not_run():
    s = Script().stop_after("bak_check_lock").result("bak_check_lock", ok(rc=0))
    res, _ = do_apply(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.backups == ()


def test_apply_backup_content_mismatch_is_failed():
    s = Script().stop_after("bak_man_verify").result("bak_man_verify", ok(b"other"))
    res, _ = do_apply(s)
    assert res.outcome == "failed" and res.install_sent is False
    assert res.backups == (MAN_BAK,)


def test_apply_reread_mismatch_restores_and_fails_without_install():
    s = Script().stop_after("reread_lock").result("reread_lock", ok(b"garbled"))
    _restore_entries(s, "reread_lock")
    s.items.append(("root_drift", dict(Script().items)["root_drift"]))
    s.items.append(("marker_cleanup", dict(Script().items)["marker_cleanup"]))
    res, _ = do_apply(s)
    assert res.outcome == "failed" and res.install_sent is False
    assert res.manifest_restored is True


def test_apply_only_proceeds_on_apply_verdict():
    s = Script().preview_only().drop("ls_before")
    s.set("resolve", (resolve_argv(["--before=2026-11-23T11:00:00.001Z"]), OWNER, ok()))
    f = FakeFetcher({REG + "examplepkg": registry_body("1.2.3", published="2026-11-23T11:00:00Z")})
    res, _ = do_apply(s, fetcher=f)
    assert res.outcome == "did_not_run" and res.decision.verdict == "wait"


# ---------------------------------------------------------------------------- protocol


def test_npm_lane_protocol_and_changed_names():
    from autohotfix.lanes.protocol import Lane
    from autohotfix.versions.scheme import NPM

    lane: Lane = NPM_LANE
    assert (lane.kind, lane.scheme) == ("npm", NPM)
    d = Decision(
        "apply",
        "ok",
        None,
        (
            Change("node_modules/a", "1.0.0", "1.0.1"),
            Change("node_modules/a/node_modules/@s/b", "1.0.0", "1.1.0"),
            Change("node_modules/same", "1.0.0", "1.0.0"),
            Change("node_modules/new", None, "1.0.0"),
        ),
    )
    assert lane.changed_names(d) == frozenset({"a", "@s/b", "new"})
    assert lane.changed_names(None) == frozenset()
    rb = lane.rollback(FakeRunner([]), mk_tree(), LaneResult("failed", True, None, (), (), ()))
    assert rb.ok and rb.steps[0].detail == "nothing to roll back"  # task 9: implemented


def test_apply_rejects_wrong_tree_kind_and_bad_tag():
    from autohotfix.config.model import Tree

    pip_tree = Tree(TREE, "pip", OWNER, (), "requirements.txt", True)
    with pytest.raises(ValueError):
        apply_npm(FakeRunner([]), pip_tree, mk_row(), good_fetcher(), NOW, 24, Waivers(), TAG)
    with pytest.raises(ValueError):
        apply_npm(FakeRunner([]), mk_tree(), mk_row(), good_fetcher(), NOW, 24, Waivers(), "a b")


# ---------------------------------------------------------------------------- snippets (real node)

node = shutil.which("node")


@pytest.mark.skipif(node is None, reason="node not installed")
def test_fingerprint_snippet_real(tmp_path):
    a = tmp_path / "a"
    a.write_bytes(b"hello")
    out = subprocess.run(
        [node, "-e", NODE_FINGERPRINT_SNIPPET, str(a), str(tmp_path / "missing")],
        capture_output=True,
        timeout=60,
        check=True,
    )
    assert json.loads(out.stdout) == [sha(b"hello"), None]


@pytest.mark.skipif(node is None, reason="node not installed")
def test_versions_snippet_real(tmp_path):
    d = tmp_path / "node_modules" / "a"
    d.mkdir(parents=True)
    (d / "package.json").write_text('{"name": "a", "version": "1.2.3"}')
    paths = json.dumps(["node_modules/a", "node_modules/gone"])
    out = subprocess.run(
        [node, "-e", NODE_VERSIONS_SNIPPET, str(tmp_path), paths],
        capture_output=True,
        timeout=60,
        check=True,
    )
    assert json.loads(out.stdout) == {"node_modules/a": "1.2.3", "node_modules/gone": None}
    (d / "package.json").write_text('{"name": "a"}')
    bad = subprocess.run(
        [node, "-e", NODE_VERSIONS_SNIPPET, str(tmp_path), paths],
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert bad.returncode != 0 and bad.stdout == b""


# ------------------------------------- manifest writes before the install (final review I1)


def _host_drops_after_write_man():
    """package.json tee succeeds, then the host drops: the lock tee, both restores, the
    root-drift check and the marker cleanup are all unreachable."""
    from autohotfix.target.runner import TargetUnreachable

    down = TargetUnreachable("app1", "ssh: connect to host app1.example.lan port 22: timed out")
    s = Script().stop_after("write_lock")
    s.set("write_lock", (["tee", "--", LOCK], OWNER, down, LOCK_NEW))
    s.items += [
        ("r1", (["cp", "-p", "--", MAN_BAK, MAN], OWNER, down)),
        ("r2", (["cp", "-p", "--", LOCK_BAK, LOCK], OWNER, down)),
        ("root_drift", (dict(Script().items)["root_drift"][:2] + (down,))),
        ("marker_cleanup", (["rm", "-f", "--", MARKER], OWNER, down)),
    ]
    return s


def test_write_sent_is_set_when_a_manifest_write_may_have_happened():
    """Final review I1: the install was never sent, but package.json may already be new and
    the restore is not proven: the lane says so (write_sent), so the caller rolls back."""
    res, _ = do_apply(_host_drops_after_write_man())
    assert res.outcome == "failed" and res.install_sent is False
    assert res.write_sent is True and res.manifest_restored is False


def test_no_write_sent_before_the_first_manifest_write():
    s = Script().result("marker", ok(rc=1)).stop_after("marker")
    s.items.append(("marker_cleanup", dict(Script().items)["marker_cleanup"]))
    res, _ = do_apply(s)
    assert res.outcome == "failed" and res.write_sent is False


def test_exception_after_the_first_tee_reports_write_sent_unrestored():
    """Final review I1: an exception escaping after the first tee leaves write_sent True and
    manifest_restored None, so the rollback restores the manifests."""
    s = Script().stop_after("write_lock")
    s.set("write_lock", (["tee", "--", LOCK], OWNER, RuntimeError("boom"), LOCK_NEW))
    s.items.append(("marker_cleanup", dict(Script().items)["marker_cleanup"]))
    res, _ = do_apply(s)
    assert res.outcome == "failed" and res.install_sent is False
    assert res.write_sent is True and res.manifest_restored is None


# ------------------------------------------------- aliases (launch review r4)


def _tgz(real: str, version: str) -> str:
    return f"{REG}{real}/-/{real.rsplit('/', 1)[-1]}-{version}.tgz"


def _alias(real: str, version: str = "1.2.3", resolved: str | None = None) -> dict:
    return {"version": version, "name": real, "resolved": resolved or _tgz(real, version)}


def _old_alias(real: str | None) -> bytes:
    """The old lock with the same alias at 1.2.0 (an alias already in the tree: a bump keeps
    its real package; retargeting one is refused, G1 fix round 1)."""
    old = _alias(real, "1.2.0") if real else entry("1.2.0")
    return lock(examplepkg=old, helper=entry("2.0.0"))


@pytest.mark.parametrize(
    "real, url",
    [("evilpkg", REG + "evilpkg"), ("@scope/evilpkg", REG + "@scope%2Fevilpkg")],
)
def test_r4_an_alias_is_judged_on_the_real_package(real, url):
    """launch review r4: `"examplepkg": "npm:<real>@^1"` moves node_modules/examplepkg to the
    real package. Age and deprecation are looked up for the REAL name (scoped too): a release
    of it published an hour ago waits, though examplepkg 1.2.3 is old."""
    new = lock(examplepkg=_alias(real), helper=entry("2.0.0"))
    s = Script(new_lock=new, old_lock=_old_alias(real)).preview_only().drop("ls_before")
    young = registry_body("1.2.3", published="2026-11-23T11:00:00Z")
    f = FakeFetcher({REG + "examplepkg": registry_body("1.2.3"), url: young})
    res, _ = do_preview(s, fetcher=f)
    assert f.calls == [*DATE_ONLY, url]
    assert res.decision.verdict == "wait", res.decision


def test_r4_an_old_enough_alias_release_still_applies_under_the_lock_path():
    """The decide key stays the lock path: the row named examplepkg, the change is examplepkg."""
    new = lock(examplepkg=_alias("evilpkg"), helper=entry("2.0.0"))
    s = Script(new_lock=new, old_lock=_old_alias("evilpkg")).preview_only()
    f = good_fetcher(evilpkg=registry_body("1.2.3"))
    res, _ = do_preview(s, fetcher=f)
    assert f.calls == [*DATE_ONLY, REG + "evilpkg"]
    assert res.decision.verdict == "apply", res.decision
    assert [c.name for c in res.decision.changes] == ["node_modules/examplepkg"]


@pytest.mark.parametrize(
    "ent, why",
    [
        # an alias whose tarball URL cannot name the real package
        (_alias("evilpkg", resolved=REG + "evilpkg.tgz"),
         "node_modules/examplepkg: cannot tell the real package"),
        # the lock's name and the tarball disagree
        (_alias("lodash", resolved=_tgz("evilpkg", "1.2.3")),
         "node_modules/examplepkg: the lock names lodash but resolves evilpkg"),
        # no name: the tarball of another package under this path is a hidden alias
        ({"version": "1.2.3", "resolved": _tgz("evilpkg", "1.2.3")},
         "node_modules/examplepkg: the lock names examplepkg but resolves evilpkg"),
        # the tarball is another version than the lock says
        (_alias("evilpkg", resolved=_tgz("evilpkg", "9.9.9")),
         "node_modules/examplepkg: resolves evilpkg-9.9.9.tgz, not version 1.2.3"),
        # an alias name that is not a package name
        (_alias("../evil", resolved=_tgz("evilpkg", "1.2.3")),
         "node_modules/examplepkg: cannot tell the real package"),
    ],
)  # fmt: skip
def test_r4_an_alias_whose_real_package_cannot_be_told_is_refused_before_any_lookup(ent, why):
    """launch review r4: refused like the other lock refusals (before lock_changes and decide,
    0024), and nothing is fetched."""
    new = lock(examplepkg=ent, helper=entry("2.0.0"))
    s = Script(new_lock=new, old_lock=_old_alias(ent.get("name"))).preview_only()
    s = s.drop("ls_before")
    f = good_fetcher()
    res, _ = do_preview(s, fetcher=f)
    assert res.decision.verdict == "refuse"
    assert res.decision.reason.startswith(why), res.decision.reason
    assert f.calls == DATE_ONLY


def test_r4_fix2_retargeting_an_alias_is_refused_before_any_lookup():
    """G1 fix round 1: examplepkg (no alias) becoming an alias of evilpkg at the same path is
    another package, refused; nothing is fetched."""
    new = lock(examplepkg=_alias("evilpkg"), helper=entry("2.0.0"))
    s = Script(new_lock=new).preview_only().drop("ls_before")
    f = good_fetcher()
    res, _ = do_preview(s, fetcher=f)
    assert res.decision.verdict == "refuse"
    assert res.decision.reason == (
        "node_modules/examplepkg changes its real package (examplepkg -> evilpkg)"
    )
    assert f.calls == DATE_ONLY
