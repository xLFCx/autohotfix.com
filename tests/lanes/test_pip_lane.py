# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""pip lane: plan, decide, backup, install, verify, pin sync (FakeRunner-scripted, no network)."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta, timezone

import pytest

from autohotfix.engine.decide import Change, Row, Waivers
from autohotfix.lanes._snippets import DEPENDENTS_SNIPPET, METADATA_SNIPPET
from autohotfix.lanes.pip import FINGERPRINT_SNIPPET, PlanFailed, apply_pip, plan_pip
from autohotfix.lanes.result import LaneResult, Step
from autohotfix.registry import FetchError
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

OWNER = "appowner"
TREE_PATH = "/srv/exampleapp"
TAG = "run-7"
NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
OLD_TEXT = b"flask==3.0.0\nexamplepkg==1.2.0  # pinned\n"
NEW_TEXT = b"flask==3.0.0\nexamplepkg==1.2.3  # pinned\n"
BASE_INSTALLED = {"examplepkg": "1.2.0", "flask": "3.0.0", "pip": "24.0"}
PIP_ENV = ["env", "PIP_CONFIG_FILE=/dev/null"]
NEW_FILE_SH = 'set -C && cat > "$1" && test -f "$1" && ! test -h "$1"'
PIP_INDEX = ["--isolated", "--index-url", "https://pypi.org/simple/"]


def wheel_url(name, version):
    """The files.pythonhosted.org wheel the fake dry run reports for name==version."""
    return f"https://files.pythonhosted.org/packages/ab/cd/{name}-{version}-py3-none-any.whl"


def wheel_sha(name, version):
    """Its sha256, which the fake PyPI JSON publishes too."""
    return hashlib.sha256(f"{name}=={version}".encode()).hexdigest()


def meta_sha(name, version):
    """The core-metadata digest PyPI publishes for name==version, and that the installed
    METADATA of a PyPI copy hashes to (0002, amended 2026-12-05, B5 review R1)."""
    return hashlib.sha256(f"METADATA {name} {version}".encode()).hexdigest()


def meta_out(**installed):
    """METADATA_SNIPPET's output for PyPI copies at those versions."""
    body = {n: [v, meta_sha(n, v)] for n, v in installed.items()}
    return ok(json.dumps({"metadata": body}).encode() + b"\n")


def hashes_body(*reqs):
    """The hashes file the owner writes before the install (0002, amended 2026-12-05)."""
    return "".join(f"{q} --hash=sha256:{wheel_sha(*q.split('=='))}\n" for q in reqs).encode()


def mk_tree(path=TREE_PATH, manifest="requirements.txt"):
    from autohotfix.config.model import Tree

    return Tree(path, "pip", OWNER, ("exampleapp.service",), manifest, True)


def mk_row(path=TREE_PATH, named=(("examplepkg", "1.2.3"),)):
    return Row("app1", path, named)


# ---- expected argv, one builder per command (every config value its own element) ----


class Cmd:
    def __init__(self, tree_path=TREE_PATH, manifest="requirements.txt", venv="venv", tag=TAG):
        self.tree = tree_path
        self.man = f"{tree_path}/{manifest}"
        self.py = f"{tree_path}/{venv}/bin/python"
        self.bak = f"{self.man}.bak.20261123-{tag}"
        self.marker = f"{tree_path}/.autohotfix-marker-{tag}"
        self.hashes = f"{tree_path}/.autohotfix-hashes-{tag}.txt"

    def probe(self, venv):
        return ["test", "-x", f"{self.tree}/{venv}/bin/python"]

    def sources(self):
        return [self.py, "-I", "-B", "-m", "pip", "config", "list"]

    def fingerprint(self):
        return [self.py, "-I", "-B", "-c", FINGERPRINT_SNIPPET, self.man]

    def plan(self, *reqs):
        return [
            *PIP_ENV, self.py, "-I", "-B", "-m", "pip", "install", "--dry-run", "--quiet",
            "--only-binary=:all:", *PIP_INDEX, "--report", "-",
            "--no-input", "--disable-pip-version-check", *reqs,
        ]  # fmt: skip

    def dependents(self, targets=None, replaced=None):
        arg = {
            "targets": {"examplepkg": "1.2.3"} if targets is None else targets,
            "replaced": {"examplepkg": []} if replaced is None else replaced,
        }
        js = json.dumps(arg, sort_keys=True, separators=(",", ":"))
        return [self.py, "-I", "-B", "-c", DEPENDENTS_SNIPPET, js]

    def pip_check(self):
        return [self.py, "-I", "-B", "-m", "pip", "check", "--disable-pip-version-check"]

    def backup_check(self):
        return ["test", "-e", self.bak]

    def backup(self):
        return ["cp", "-p", "--", self.man, self.bak]

    def cat_bak(self):
        return ["cat", "--", self.bak]

    def touch(self):
        return ["touch", "--", self.marker]

    def tee_hashes(self):
        return ["sh", "-c", NEW_FILE_SH, "sh", self.hashes]

    def provenance(self, *names):
        return [
            self.py,
            "-I",
            "-B",
            "-c",
            METADATA_SNIPPET,
            json.dumps(list(names or ["examplepkg"])),
        ]

    def install(self, *reqs):
        """reqs only document the call: the versions travel in the hashes file."""
        return [
            *PIP_ENV, self.py, "-I", "-m", "pip", "install", "--no-deps", "--only-binary=:all:",
            *PIP_INDEX, "--require-hashes", "--no-input", "--disable-pip-version-check",
            "-r", self.hashes,
        ]  # fmt: skip

    def rm_hashes(self):
        return ["rm", "-f", "--", self.hashes]

    def rollback_install(self, *reqs):
        """Rollback: the old versions by name, from pypi.org only (0002, amended 2026-12-05)."""
        return [
            *PIP_ENV, self.py, "-I", "-m", "pip", "install", "--no-deps", "--only-binary=:all:",
            *PIP_INDEX, "--no-input", "--disable-pip-version-check", *reqs,
        ]  # fmt: skip

    def cat_man(self):
        return ["cat", "--", self.man]

    def tee(self):
        return ["tee", "--", self.man]

    def restore(self):
        return ["cp", "-p", "--", self.bak, self.man]

    def find(self):
        return ["find", self.tree, "-xdev", "-newer", self.marker, "-user", "root", "-print0"]

    def rm_marker(self):
        return ["rm", "-f", "--", self.marker]


# ---- fixtures for command outputs ----


def ok(stdout=b"", rc=0):
    return Result(rc, stdout, b"")


def fp(text=OLD_TEXT, installed=None, mtime=1_700_000_000_000_000_000):
    inst = BASE_INSTALLED if installed is None else installed
    body = {
        "manifest": [len(text), mtime, hashlib.sha256(text).hexdigest()],
        "installed": sorted([k, v] for k, v in inst.items()),
    }
    return ok(json.dumps(body).encode() + b"\n")


def report(*pkgs):
    return ok(
        json.dumps(
            {
                "version": "1",
                "install": [
                    {
                        "metadata": {"name": n, "version": v},
                        "download_info": {
                            "url": wheel_url(n, v),
                            "archive_info": {"hashes": {"sha256": wheel_sha(n, v)}},
                        },
                    }
                    for n, v in pkgs
                ],
            }
        ).encode()
    )


def pypi_body(name, version, uploaded="2026-11-20T09:30:00Z", yanked=False):
    return {
        "info": {"name": name, "version": version, "yanked": yanked},
        "urls": [
            {
                "upload_time_iso_8601": uploaded,
                "yanked": yanked,
                "digests": {"sha256": wheel_sha(name, version)},
                "core-metadata": {"sha256": meta_sha(name, version)},
            }
        ],
    }


def url(name, version):
    return f"https://pypi.org/pypi/{name}/{version}/json"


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


def good_fetcher():
    return FakeFetcher(
        {
            url("examplepkg", "1.2.3"): pypi_body("examplepkg", "1.2.3"),
            url("examplepkg", "1.2.0"): pypi_body("examplepkg", "1.2.0", "2026-10-01T09:30:00Z"),
        }
    )


def uid_entry(owner=OWNER, res=None):
    """Decision 0012: the first runner call resolves the tree owner's uid, as the SSH user."""
    return (["id", "-u", "--", owner], None, ok(b"1001\n") if res is None else res)


def with_uid(entries):
    return [uid_entry(), *entries]


UNREACH = TargetUnreachable("app1", "ssh: connect to host app1.example.lan port 22: timed out")
TIMED_OUT = Result(-1, b"", b"timeout", True)
NOT_BLOCKED = Result(0, b'{"blocked": []}\n', b"")
CHECK_CLEAN = Result(0, b"No broken requirements found.\n", b"")


class Script:
    """The happy-path command sequence by step key; tests replace/truncate entries."""

    def __init__(self, c: Cmd | None = None):
        self.c = c = c or Cmd()
        after = {**BASE_INSTALLED, "examplepkg": "1.2.3"}
        self.items: list[tuple[str, tuple]] = [
            ("probe", (c.probe("venv"), OWNER, ok())),
            ("sources", (c.sources(), OWNER, ok())),
            ("fp_before", (c.fingerprint(), OWNER, fp())),
            ("plan", (c.plan("examplepkg==1.2.3"), OWNER, report(("examplepkg", "1.2.3")))),
            ("dependents", (c.dependents(), OWNER, NOT_BLOCKED)),
            ("pip_check_before", (c.pip_check(), OWNER, CHECK_CLEAN)),
            ("provenance", (c.provenance(), OWNER, meta_out(examplepkg="1.2.0"))),
            ("fp_after_plan", (c.fingerprint(), OWNER, fp())),
            ("pre_read", (c.cat_man(), OWNER, ok(OLD_TEXT))),
            ("backup_check", (c.backup_check(), OWNER, ok(rc=1))),
            ("backup", (c.backup(), OWNER, ok())),
            ("backup_verify", (c.cat_bak(), OWNER, ok(OLD_TEXT))),
            ("marker", (c.touch(), OWNER, ok())),
            ("hashes_file", (c.tee_hashes(), OWNER, ok(), hashes_body("examplepkg==1.2.3"))),
            ("install", (c.install("examplepkg==1.2.3"), OWNER, ok())),
            ("hashes_rm", (c.rm_hashes(), OWNER, ok())),
            ("verify_install", (c.fingerprint(), OWNER, fp(installed=after))),
            ("pip_check_after", (c.pip_check(), OWNER, CHECK_CLEAN)),
            ("pin_read", (c.cat_man(), OWNER, ok(OLD_TEXT))),
            ("pin_write", (c.tee(), OWNER, ok(NEW_TEXT), NEW_TEXT)),
            ("manifest_reread", (c.cat_man(), OWNER, ok(NEW_TEXT))),
            ("root_drift", (c.find(), None, ok())),
            ("marker_cleanup", (c.rm_marker(), OWNER, ok())),
        ]

    def set(self, key, entry):
        self.items = [(k, entry if k == key else e) for k, e in self.items]
        return self

    def result(self, key, res):
        e = dict(self.items)[key]
        return self.set(key, (e[0], e[1], res, *e[3:]))

    def drop(self, *keys):
        self.items = [(k, e) for k, e in self.items if k not in keys]
        return self

    def stop_after(self, key):
        i = [k for k, _ in self.items].index(key)
        self.items = self.items[: i + 1]
        return self

    def insert_after(self, key, new_key, entry):
        i = [k for k, _ in self.items].index(key)
        self.items.insert(i + 1, (new_key, entry))
        return self

    def runner(self):
        return FakeRunner(with_uid([e for _, e in self.items]))


def run(script, fetcher=None, tree=None, row=None, waivers=None, tag=TAG, now=NOW):
    r = script.runner()
    res = apply_pip(
        r,
        tree or mk_tree(),
        row or mk_row(),
        fetcher if fetcher is not None else good_fetcher(),
        now,
        24,
        waivers or Waivers(),
        tag,
    )
    r.assert_done()
    return res, r


def step(res: LaneResult, name: str) -> Step:
    found = [s for s in res.steps if s.name == name]
    assert found, f"no step {name!r} in {[s.name for s in res.steps]}"
    return found[-1]


# ---------------------------------------------------------------------------- happy path


def test_happy_path_exact_sequence_passes():
    """0001 exact versions, 0012 owner, 0014 backup name, 0015 preview proof, 0020 re-read,
    0010 pin sync, 0021 passed + all_checks_ran, 0043 argv only."""
    s = Script()
    res, r = run(s)
    assert res.outcome == "passed"
    assert res.all_checks_ran is True
    assert res.decision is not None and res.decision.verdict == "apply"
    assert res.decision.changes == (Change("examplepkg", "1.2.0", "1.2.3"),)
    assert res.backups == ("/srv/exampleapp/requirements.txt.bak.20261123-run-7",)
    assert res.root_drift == ()
    assert all(st.ok for st in res.steps), res.steps
    assert [st.name for st in res.steps] == [
        "venv", "source_check", "fingerprint_before", "plan", "dependents", "dependency_baseline",
        "provenance_read", "fingerprint_after_plan", "registry", "decide", "provenance", "artifact_check", "pin_precheck", "backup_check", "backup",
        "backup_verify", "marker", "hashes_file", "install", "hashes_cleanup", "verify_install", "dependency_check", "pin_read", "pin_write", "manifest_reread", "pin_verify", "root_drift", "marker_cleanup",
    ]  # fmt: skip
    # every non-root command ran as the tree owner; only the uid lookup and the root-drift
    # find ran without as_user
    assert [c.as_user for c in r.calls].count(None) == 2
    assert r.calls[0].argv == ["id", "-u", "--", OWNER] and r.calls[0].as_user is None
    assert r.calls[-2].argv[0] == "find" and r.calls[-2].as_user is None
    # the tee got exactly the synced text
    tee = next(c for c in r.calls if c.argv == s.c.tee())
    assert tee.input == NEW_TEXT


def test_every_config_value_is_its_own_argv_element():
    """0043: a tree path with a space stays one element; no element is a space-joined command."""
    tp = "/srv/example app"
    c = Cmd(tree_path=tp)
    s = Script(c)
    res, r = run(s, tree=mk_tree(path=tp), row=mk_row(path=tp))
    assert res.outcome == "passed"
    for call in r.calls:
        for el in call.argv:
            if el in (FINGERPRINT_SNIPPET, DEPENDENTS_SNIPPET, METADATA_SNIPPET):
                continue
            if " " in el and el != NEW_FILE_SH:
                assert el.startswith(tp), (el, call.argv)
    assert ["test", "-x", "/srv/example app/venv/bin/python"] == r.calls[1].argv
    assert ["cp", "-p", "--", f"{tp}/requirements.txt", c.bak] in [x.argv for x in r.calls]


def test_dot_venv_is_used_when_venv_is_absent():
    """0012: the venv python is probed as the owner; .venv is the fallback."""
    c = Cmd(venv=".venv")
    s = Script(c)
    s.set("probe", (c.probe(".venv"), OWNER, ok()))
    s.items.insert(0, ("probe0", (c.probe("venv"), OWNER, ok(rc=1))))
    res, _ = run(s)
    assert res.outcome == "passed"
    assert "/srv/exampleapp/.venv/bin/python" in step(res, "venv").detail


def test_no_venv_is_did_not_run():
    """0021: no venv means nothing could be checked or written: did_not_run."""
    c = Cmd()
    s = Script(c)
    s.items = [
        ("p1", (c.probe("venv"), OWNER, ok(rc=1))),
        ("p2", (c.probe(".venv"), OWNER, ok(rc=1))),
    ]
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False
    assert res.decision is None
    assert step(res, "venv").detail == "no venv"


# ---------------------------------------------------------------------------- preview (0015)


def test_preview_that_changed_the_target_fails():
    """0015: fingerprint before plan != after plan is a failure, never did_not_run."""
    s = Script().result("fp_after_plan", fp(mtime=1_700_000_000_000_000_001))
    s.stop_after("fp_after_plan")
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is False
    assert step(res, "fingerprint_after_plan").detail == "preview changed the target"


def test_preview_that_changed_installed_set_fails():
    """0015: the installed-package set is part of the fingerprint."""
    s = Script().result("fp_after_plan", fp(installed={**BASE_INSTALLED, "examplepkg": "1.2.3"}))
    s.stop_after("fp_after_plan")
    res, _ = run(s)
    assert res.outcome == "failed"


def test_old_pip_without_report_is_did_not_run():
    """0021: pip < 22.2 has no --report; the lane cannot plan, so did_not_run."""
    err = b"ERROR: unrecognized arguments: --report\n"
    s = Script().result("plan", Result(2, b"", err)).stop_after("plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert step(res, "plan").detail == "pip too old for --report"


def test_plan_failure_is_did_not_run():
    """0021: a dry run that errors (resolver failure) wrote nothing we install: did_not_run."""
    s = Script().result("plan", Result(1, b"", b"ResolutionImpossible")).stop_after("plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        b'{"version": "1"}',
        b'{"install": [{"metadata": {"name": "examplepkg"}}]}',
        b'{"install": [{"metadata": {"name": 1, "version": "1.2.3"}}]}',
        b'{"install": [{"nometadata": {}}]}',
        b'{"install": {}}',
    ],
)
def test_bad_report_shape_is_did_not_run(body):
    """0021: an unparseable plan never proceeds; it is did_not_run before any write."""
    s = Script().result("plan", ok(body)).stop_after("plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False


@pytest.mark.parametrize(
    "out",
    [
        b"garbage",
        b'{"manifest": [1, 2], "installed": []}',
        b'{"manifest": [1, 2, "zz"], "installed": []}',
        b'{"manifest": [1, 2, "' + b"a" * 64 + b'"], "installed": [["x"]]}',
        b'{"manifest": [1, 2, "' + b"a" * 64 + b'"]}',
    ],
)
def test_bad_fingerprint_before_install_is_did_not_run(out):
    """0015/0021: a fingerprint that cannot be parsed before install is did_not_run."""
    s = Script().result("fp_before", ok(out)).stop_after("fp_before")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False


def test_fingerprint_nonzero_rc_is_did_not_run():
    """0021: the snippet exits non-zero on any error."""
    s = Script().result("fp_before", Result(1, b"", b"Traceback")).stop_after("fp_before")
    res, _ = run(s)
    assert res.outcome == "did_not_run"


# ---------------------------------------------------------------------------- decide


def test_extra_package_in_report_is_refused_before_any_write():
    """0006: a package beyond the named ones is refused; 0024 nothing written; all checks ran."""
    s = Script().result("plan", report(("examplepkg", "1.2.3"), ("newdep", "0.1.0")))
    s.stop_after("fp_after_plan")
    targets = {"examplepkg": "1.2.3", "newdep": "0.1.0"}  # newdep is new: not in replaced
    s.set("dependents", (s.c.dependents(targets), OWNER, NOT_BLOCKED))
    f = FakeFetcher(
        {
            url("examplepkg", "1.2.3"): pypi_body("examplepkg", "1.2.3"),
            url("newdep", "0.1.0"): pypi_body("newdep", "0.1.0"),
        }
    )
    res, _ = run(s, fetcher=f)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is True
    assert res.decision.verdict == "refuse"
    assert "newdep" in res.decision.reason
    assert res.backups == ()


def test_young_release_waits():
    """0002: under the age floor -> wait with eligible_at; nothing written."""
    f = FakeFetcher(
        {url("examplepkg", "1.2.3"): pypi_body("examplepkg", "1.2.3", "2026-11-23T06:00:00Z")}
    )
    s = Script().stop_after("fp_after_plan")
    res, _ = run(s, fetcher=f)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is True
    assert res.decision.verdict == "wait"
    assert res.decision.eligible_at == datetime(2026, 11, 24, 6, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    "fail",
    [FetchError(url("examplepkg", "1.2.3"), "timed out"), {"info": "broken"}],
)
def test_lookup_failure_is_did_not_run(fail):
    """0004: a failed lookup is did_not_run with all_checks_ran False."""
    f = FakeFetcher({url("examplepkg", "1.2.3"): fail})
    s = Script().stop_after("fp_after_plan")
    res, _ = run(s, fetcher=f)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False
    assert res.decision.verdict == "did_not_run"
    assert "lookup failed" in res.decision.reason


def test_fetches_only_new_versions_and_nothing_for_zero_changes():
    """0004: facts are fetched for each change's new version only; none when nothing changes."""
    f = good_fetcher()
    run(Script(), fetcher=f)
    # the new version's facts, then the installed version's core-metadata digests (B5 R1)
    assert f.calls == [url("examplepkg", "1.2.3"), url("examplepkg", "1.2.0")]

    f2 = FakeFetcher()
    s = Script().result("plan", report()).drop("dependents", "pip_check_before", "provenance")
    s.stop_after("fp_after_plan")
    res, _ = run(s, fetcher=f2)
    assert f2.calls == []
    assert res.decision.verdict == "refuse"
    assert res.outcome == "did_not_run"


def test_major_is_refused_without_waiver():
    """0007: a named major bump is refused."""
    s = Script().result("plan", report(("examplepkg", "2.0.0"))).stop_after("fp_after_plan")
    s.set("plan", (s.c.plan("examplepkg==2.0.0"), OWNER, report(("examplepkg", "2.0.0"))))
    s.set("dependents", (s.c.dependents({"examplepkg": "2.0.0"}), OWNER, NOT_BLOCKED))
    f = FakeFetcher({url("examplepkg", "2.0.0"): pypi_body("examplepkg", "2.0.0")})
    res, _ = run(s, fetcher=f, row=mk_row(named=(("examplepkg", "2.0.0"),)))
    assert res.decision.verdict == "refuse"
    assert res.outcome == "did_not_run"


# ---------------------------------------------------------------------------- ruling 1 boundaries


def test_unreachable_before_plan_is_did_not_run():
    """0021: unreachable at the first probe: nothing ran."""
    s = Script().result("probe", UNREACH).stop_after("probe")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False
    assert "unreachable" in step(res, "venv").detail


@pytest.mark.parametrize("outcome", [UNREACH, TIMED_OUT])
def test_unreachable_or_timeout_during_plan_is_did_not_run(outcome):
    """0021 ruling 1: before the install command is sent -> did_not_run."""
    s = Script().result("plan", outcome).stop_after("plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False


@pytest.mark.parametrize("outcome", [UNREACH, TIMED_OUT])
def test_unreachable_at_backup_is_failed(outcome):
    """0014/0021 ruling 1: from the backup on, anything may have been written -> failed."""
    s = Script().result("backup", outcome).stop_after("backup")
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is False
    assert res.backups == (s.c.bak,)


def test_backup_content_mismatch_is_failed():
    """0014: the backup is read back and compared to the manifest fingerprint."""
    s = Script().result("backup_verify", ok(b"something else\n")).stop_after("backup_verify")
    res, _ = run(s)
    assert res.outcome == "failed"
    assert step(res, "backup_verify").ok is False


def test_backup_name_exists_is_did_not_run_and_nothing_copied():
    """0014/0021: never overwrite an existing backup name; nothing was written, every check
    gave a verdict: did_not_run with all_checks_ran True."""
    s = Script().result("backup_check", ok(rc=0)).stop_after("backup_check")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is True
    assert res.backups == ()
    assert step(res, "backup_check").detail == f"backup {s.c.bak} already exists"


@pytest.mark.parametrize("outcome", [UNREACH, TIMED_OUT])
def test_drop_during_install_is_failed_without_all_checks(outcome):
    """0020/0021 ruling 1: the install was sent; outcome unknown -> failed, all_checks_ran False."""
    s = Script().result("install", outcome)
    s.result("verify_install", UNREACH)
    s.drop("pin_read", "pin_write", "manifest_reread", "pip_check_after")
    s.insert_after("verify_install", "restore", (s.c.restore(), OWNER, UNREACH))
    s.result("root_drift", UNREACH).result("marker_cleanup", UNREACH)
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is False
    assert "may be left at the new versions" in step(res, "restore_manifest").detail


def test_timeout_during_install_but_every_later_check_ran():
    """0021 ruling 1: failed, but all_checks_ran True when every later check completed."""
    s = Script().result("install", TIMED_OUT)
    s.drop("pin_read", "pin_write", "manifest_reread")
    s.insert_after("pip_check_after", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(OLD_TEXT)))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is True
    assert step(res, "install").ok is False


def test_unreachable_after_install_is_failed():
    """0020/0021: the re-read could not run -> failed and all_checks_ran False."""
    s = Script().result("verify_install", UNREACH)
    s.drop("pin_read", "pin_write", "manifest_reread", "pip_check_after")
    s.insert_after("verify_install", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(OLD_TEXT)))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is False


def test_install_nonzero_rc_fails_and_restores():
    """0020: a failed install command fails the row and restores the manifest."""
    s = Script().result("install", Result(1, b"", b"ERROR: no matching distribution"))
    s.result("verify_install", fp())
    s.drop("pin_read", "pin_write", "manifest_reread")
    s.insert_after("pip_check_after", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(OLD_TEXT)))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is True


def test_bad_fingerprint_after_install_is_failed():
    """0020/0021: an unparseable re-read after install is failed, never did_not_run."""
    s = Script().result("verify_install", ok(b"garbage"))
    s.drop("pin_read", "pin_write", "manifest_reread", "pip_check_after")
    s.insert_after("verify_install", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(OLD_TEXT)))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is False


# ---------------------------------------------------------------------------- re-read (0020)


def _mismatch_script(restore_read):
    s = Script().result("verify_install", fp())  # still 1.2.0
    s.drop("pin_read", "pin_write", "manifest_reread")
    s.insert_after("pip_check_after", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, restore_read))
    return s


def test_version_mismatch_fails_and_restores_manifest_verified():
    """0020: installed version != target -> failed, manifest restored from the backup, verified."""
    res, r = run(_mismatch_script(ok(OLD_TEXT)))
    assert res.outcome == "failed"
    assert res.all_checks_ran is True
    v = step(res, "verify_install")
    assert v.ok is False and "examplepkg" in v.detail
    rs = step(res, "restore_manifest")
    assert rs.ok is True
    assert "restore verified" in rs.detail
    assert "may be left at the new versions" in rs.detail
    assert ["cp", "-p", "--", Cmd().bak, Cmd().man] in [c.argv for c in r.calls]


def test_version_mismatch_restore_unverified():
    """0020: a restore whose re-read differs from the backup is recorded as unverified."""
    res, _ = run(_mismatch_script(ok(b"other\n")))
    assert res.outcome == "failed"
    rs = step(res, "restore_manifest")
    assert rs.ok is False and "restore NOT verified" in rs.detail


def test_version_mismatch_restore_read_unreachable():
    """0020/0021: a restore that could not be re-read leaves all_checks_ran False."""
    res, _ = run(_mismatch_script(UNREACH))
    assert res.outcome == "failed"
    assert res.all_checks_ran is False
    assert step(res, "restore_manifest").ok is False


def test_unexpected_package_change_after_install_fails():
    """0020: --no-deps install must change only the decided packages."""
    after = {**BASE_INSTALLED, "examplepkg": "1.2.3", "flask": "3.1.0"}
    s = _mismatch_script(ok(OLD_TEXT)).result("verify_install", fp(installed=after))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert "flask" in step(res, "verify_install").detail


# ---------------------------------------------------------------------------- root drift (0012)


def test_root_drift_found_is_failed_listing_paths():
    """0012: new root-owned files in the tree after the install are a failure."""
    paths = b"/srv/exampleapp/venv/lib/x.pyc\0/srv/exampleapp/venv/bin/y\0"
    s = Script().result("root_drift", ok(paths))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is True
    assert res.root_drift == ("/srv/exampleapp/venv/lib/x.pyc", "/srv/exampleapp/venv/bin/y")
    assert step(res, "root_drift").ok is False


def test_root_drift_list_is_capped_at_50():
    """0012: the drift list is capped at 50 paths with the total count in the detail."""
    paths = b"".join(f"/srv/exampleapp/f{i}\0".encode() for i in range(60))
    s = Script().result("root_drift", ok(paths))
    res, _ = run(s)
    assert len(res.root_drift) == 50
    assert "60" in step(res, "root_drift").detail


def test_root_drift_find_error_is_failed_incomplete():
    """0012/0021: a find that errors is a check that did not complete."""
    s = Script().result("root_drift", Result(1, b"", b"find: permission denied"))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is False


def test_marker_cleanup_failure_is_recorded_only():
    """0012: marker removal is best effort; recorded but does not fail a passed run."""
    s = Script().result("marker_cleanup", Result(1, b"", b"rm: cannot remove"))
    res, _ = run(s)
    assert res.outcome == "passed"
    assert step(res, "marker_cleanup").ok is False


# ---------------------------------------------------------------------------- pin sync (0010)


def test_hash_manifest_fails_at_pin_sync_without_writing():
    """decision 0010: the write phase re-reads; a manifest that became unsyncable after the
    pre-check (changed between preview and write) is the second check -> failed, nothing written."""
    text = b"examplepkg==1.2.0 --hash=sha256:" + b"a" * 64 + b"\n"
    s = Script()
    s.result("fp_before", fp(text)).result("fp_after_plan", fp(text))
    s.result("backup_verify", ok(text))
    s.result("verify_install", fp(text, {**BASE_INSTALLED, "examplepkg": "1.2.3"}))
    s.result("pin_read", ok(text))
    s.drop("pin_write", "manifest_reread")
    res, r = run(s)
    assert res.outcome == "failed"
    assert step(res, "pin_sync").ok is False
    assert not [c for c in r.calls if c.argv == s.c.tee()]


def test_range_pin_passes_with_detail():
    """decision 0010 ruling 3: a range (not ==) pin is left alone and recorded as not pinned."""
    text = b"examplepkg>=1.0\n"
    s = Script()
    s.result("pre_read", ok(text))
    s.result("fp_before", fp(text)).result("fp_after_plan", fp(text))
    s.result("backup_verify", ok(text))
    s.result("verify_install", fp(text, {**BASE_INSTALLED, "examplepkg": "1.2.3"}))
    s.result("pin_read", ok(text))
    s.drop("pin_write")
    s.result("manifest_reread", ok(text))
    res, _ = run(s)
    assert res.outcome == "passed"
    assert "examplepkg: not pinned in manifest" in step(res, "pin_verify").detail


def test_other_version_eq_pin_fails():
    """0010 ruling 3: an == pin at another version after sync is a failure."""
    text = b"examplepkg>=1.0,==1.2.0\n"
    s = Script()
    s.result("pre_read", ok(text))
    s.result("fp_before", fp(text)).result("fp_after_plan", fp(text))
    s.result("backup_verify", ok(text))
    s.result("verify_install", fp(text, {**BASE_INSTALLED, "examplepkg": "1.2.3"}))
    s.result("pin_read", ok(text))
    s.drop("pin_write")
    s.result("manifest_reread", ok(text))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert step(res, "pin_verify").ok is False
    assert "1.2.0" in step(res, "pin_verify").detail


def test_teed_content_mismatch_fails_and_restores():
    """0010/0020 ruling 4: the written manifest must re-read byte-for-byte as sent."""
    s = Script().result("manifest_reread", ok(b"truncated"))
    s.insert_after("manifest_reread", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(OLD_TEXT)))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert step(res, "manifest_reread").ok is False
    assert step(res, "restore_manifest").ok is True


def test_tee_unreachable_fails_and_restores():
    """0010/0021: a write that may have partly happened is restored and failed."""
    s = Script().result("pin_write", UNREACH).drop("manifest_reread")
    s.insert_after("pin_write", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(OLD_TEXT)))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is False


# ---------------------------------------------------------------------------- arguments


@pytest.mark.parametrize("tag", ["", "-x", "a b", "a/b", "x" * 42, "a;b", ".x", "ä"])
def test_bad_tag_is_value_error(tag):
    """0014/0043: the tag goes into file names; it must be a safe token."""
    with pytest.raises(ValueError):
        apply_pip(FakeRunner([]), mk_tree(), mk_row(), FakeFetcher(), NOW, 24, Waivers(), tag)


def test_naive_now_and_wrong_row_are_value_errors():
    """0014: the backup date is the UTC date of an aware `now`; the row must name this tree."""
    with pytest.raises(ValueError):
        apply_pip(
            FakeRunner([]), mk_tree(), mk_row(), FakeFetcher(), datetime(2026, 11, 23), 24,
            Waivers(), TAG,
        )  # fmt: skip
    with pytest.raises(ValueError):
        apply_pip(
            FakeRunner([]), mk_tree(), mk_row(path="/srv/other"), FakeFetcher(), NOW, 24,
            Waivers(), TAG,
        )  # fmt: skip


def test_backup_date_is_utc_date_of_now():
    """0014: date is UTC, not local: 2026-11-23T19:30-05:00 is 2026-11-24 UTC."""
    now = datetime(2026, 11, 23, 19, 30, tzinfo=timezone(timedelta(hours=-5)))
    c = Cmd()
    s = Script(c).stop_after("backup_check")
    bak = c.bak.replace("20261123", "20261124")
    s.set("backup_check", (["test", "-e", bak], OWNER, ok(rc=0)))
    res, _ = run(s, now=now)
    assert res.outcome == "did_not_run"  # M1: an existing name stops before any write
    assert step(res, "backup_check").detail == f"backup {bak} already exists"


# ---------------------------------------------------------------------------- plan_pip


def test_plan_pip_returns_changes():
    """0015: plan_pip runs probe, fingerprint, dry run, fingerprint and returns the changes."""
    s = Script().drop("dependents", "pip_check_before", "provenance").stop_after("fp_after_plan")
    r = s.runner()
    changes = plan_pip(r, mk_tree(), mk_row())
    r.assert_done()
    assert changes == (Change("examplepkg", "1.2.0", "1.2.3"),)


def test_plan_pip_new_package_has_old_none():
    """0006: a package not installed before shows old=None."""
    s = Script().result("plan", report(("examplepkg", "1.2.3"), ("New_Dep", "0.1")))
    s.drop("dependents", "pip_check_before", "provenance").stop_after("fp_after_plan")
    r = s.runner()
    changes = plan_pip(r, mk_tree(), mk_row())
    assert Change("new-dep", None, "0.1") in changes


def test_plan_pip_raises_with_result_on_failure():
    """0021: a plan that could not run raises PlanFailed carrying a did_not_run result."""
    s = Script().result("probe", UNREACH).stop_after("probe")
    with pytest.raises(PlanFailed) as ei:
        plan_pip(s.runner(), mk_tree(), mk_row())
    assert ei.value.result.outcome == "did_not_run"


# ---------------------------------------------------------------------------- the snippet itself


def test_fingerprint_snippet_runs_and_prints_one_json_line(tmp_path):
    """0015: the real snippet prints {manifest: [size, mtime_ns, sha256], installed: [...]}."""
    m = tmp_path / "requirements.txt"
    m.write_bytes(OLD_TEXT)
    cp = subprocess.run(
        [sys.executable, "-c", FINGERPRINT_SNIPPET, str(m)], capture_output=True, check=False
    )
    assert cp.returncode == 0, cp.stderr
    lines = cp.stdout.decode().splitlines()
    assert len(lines) == 1
    body = json.loads(lines[0])
    size, mtime_ns, sha = body["manifest"]
    assert size == len(OLD_TEXT)
    assert mtime_ns == m.stat().st_mtime_ns
    assert sha == hashlib.sha256(OLD_TEXT).hexdigest()
    names = [n for n, _ in body["installed"]]
    assert names == sorted(names)
    assert "pytest" in names


def test_fingerprint_snippet_fails_on_missing_manifest(tmp_path):
    """0015: any error exits non-zero."""
    cp = subprocess.run(
        [sys.executable, "-c", FINGERPRINT_SNIPPET, str(tmp_path / "nope")],
        capture_output=True,
        check=False,
    )
    assert cp.returncode != 0
    assert cp.stdout == b""


# ---------------------------------------------------------------------------- fix round 1


def test_plan_and_install_are_binary_only_and_isolated():
    """0015/0012: the preview never builds a source dist; the venv python runs with -I."""
    _res, r = run(Script())
    plan = next(c.argv for c in r.calls if "--dry-run" in c.argv)
    inst = next(c.argv for c in r.calls if "--no-deps" in c.argv)
    assert "--only-binary=:all:" in plan and "--only-binary=:all:" in inst
    for c in r.calls:
        argv = c.argv[2:] if c.argv[:2] == PIP_ENV else c.argv
        if argv[0].endswith("/bin/python"):
            assert argv[1] == "-I"
            # every read runs with -B (writes no bytecode); only the install may write
            assert (argv[2] == "-B") == ("--no-deps" not in argv), argv


@pytest.mark.parametrize(
    "err",
    [
        (
            b"ERROR: Could not find a version that satisfies the requirement examplepkg==1.2.3 "
            b"(from versions: none)\nERROR: No matching distribution found for examplepkg==1.2.3\n"
        ),
        b"ERROR: No matching distribution found for examplepkg==1.2.3\n",
    ],
)
def test_sdist_only_release_is_did_not_run_with_reason(err):
    """0015/0021: a version with no wheel is never built from source; did_not_run."""
    s = Script().result("plan", Result(1, b"", err)).stop_after("plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert step(res, "plan").detail == (
        "no wheel, or no such version reachable, for examplepkg==1.2.3 "
        "(source builds are not allowed)"
    )


class _Boom(OSError):
    pass


class _RaisingRunner(FakeRunner):
    def __init__(self, script, at):
        super().__init__(script)
        self.at = at

    def run(self, argv, **kw):
        if len(self.calls) == self.at:
            self.calls.append(None)
            raise _Boom("ssh binary missing")
        return super().run(argv, **kw)


def test_unexpected_exception_in_preview_is_did_not_run():
    """0021: an unexpected error never escapes; before any write it is did_not_run."""
    s = Script()
    r = _RaisingRunner(with_uid([e for _, e in s.items[:2]]), at=3)
    res = apply_pip(r, mk_tree(), mk_row(), good_fetcher(), NOW, 24, Waivers(), TAG)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False
    assert "_Boom" in res.steps[-1].detail and "ssh binary missing" in res.steps[-1].detail


def test_unexpected_exception_at_install_is_failed_with_cleanup():
    """0021/0014/0012: after the backup an unexpected error is failed; backup listed; marker
    removal still attempted."""
    s = Script()
    keys = [k for k, _ in s.items]
    i = keys.index("install")
    entries = [e for _, e in s.items[:i]] + [dict(s.items)["marker_cleanup"]]
    r = _RaisingRunner(with_uid(entries), at=i + 1)
    res = apply_pip(r, mk_tree(), mk_row(), good_fetcher(), NOW, 24, Waivers(), TAG)
    r.assert_done()
    assert res.outcome == "failed"
    assert res.all_checks_ran is False
    assert res.backups == (s.c.bak,)
    assert any("_Boom" in st.detail for st in res.steps)
    assert res.steps[-1].name == "marker_cleanup"


def test_named_package_already_at_target_is_a_noop_change():
    """0001: a named package already installed at its target is reported as a no-op, so
    decide says "nothing to change" rather than "resolver did not install"."""
    s = Script().set("plan", (Cmd().plan("examplepkg==1.2.0"), OWNER, report()))
    s.drop(
        "dependents", "pip_check_before", "provenance"
    )  # nothing to install: no range check, no baseline
    s.stop_after("fp_after_plan")
    f = FakeFetcher()
    res, _ = run(s, fetcher=f, row=mk_row(named=(("examplepkg", "1.2.0"),)))
    assert res.decision.verdict == "refuse"
    assert res.decision.reason == "nothing to change"
    assert f.calls == []
    r = s.runner()
    assert plan_pip(r, mk_tree(), mk_row(named=(("examplepkg", "1.2.0"),))) == (
        Change("examplepkg", "1.2.0", "1.2.0"),
    )


@pytest.mark.parametrize("outcome", [UNREACH, TIMED_OUT, Result(2, b"", b"test: error")])
def test_backup_check_not_answered_is_did_not_run(outcome):
    """0014/0021: `test -e` writes nothing, so a failure there is did_not_run."""
    s = Script().result("backup_check", outcome).stop_after("backup_check")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False
    assert res.backups == ()


def test_venv_probe_error_is_did_not_run_not_no_venv():
    """0021: a probe that errored is not evidence of a missing venv."""
    s = Script().result("probe", Result(2, b"", b"test: extra argument")).stop_after("probe")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert step(res, "venv").detail == "venv probe failed (rc 2)"


def test_root_drift_wording():
    """0012: the drift step names what was found."""
    s = Script().result("root_drift", ok(b"/srv/exampleapp/x\0"))
    res, _ = run(s)
    assert "root-owned paths modified since the marker" in step(res, "root_drift").detail


# ---------------------------------------------------------------- final review fix wave


def _root_tree():
    from autohotfix.config.model import Tree

    return Tree(TREE_PATH, "pip", "root", ("exampleapp.service",), "requirements.txt", True)


def test_root_owner_is_refused_before_any_call():
    """0012: package work never runs as root. A root-owned tree is refused before any runner
    call, in apply and in preview, as did_not_run."""
    from autohotfix.lanes.pip import preview_pip

    want = "tree owner is root: package work never runs as root (decision 0012)"
    r = FakeRunner([])
    f = FakeFetcher()
    res = apply_pip(r, _root_tree(), mk_row(), f, NOW, 24, Waivers(), TAG)
    assert res.outcome == "did_not_run"
    assert res.decision is None
    assert res.backups == ()
    assert res.steps[-1].detail == want
    assert r.calls == [] and f.calls == []
    res = preview_pip(r, _root_tree(), mk_row(), f, NOW, 24, Waivers())
    assert res.outcome == "did_not_run"
    assert res.steps[-1].detail == want
    assert r.calls == [] and f.calls == []


# I6: typed rollback facts for plan 3


def report_urls(*pkgs):
    """A dry-run report whose entries carry download_info (None = key absent)."""
    items = []
    for n, v, u in pkgs:
        item = {"metadata": {"name": n, "version": v}}
        if u is not None:
            sha = wheel_sha(n.lower(), v)
            item["download_info"] = {"url": u, "archive_info": {"hashes": {"sha256": sha}}}
        items.append(item)
    return ok(json.dumps({"version": "1", "install": items}).encode())


WHEEL = wheel_url("examplepkg", "1.2.3")


def test_rollback_facts_on_a_passed_run():
    """I6: install_sent, before, after, manifest_restored (None: none attempted), artifacts."""
    s = Script()
    s.result("plan", report_urls(("ExamplePkg", "1.2.3", WHEEL)))
    res, _ = run(s)
    assert res.outcome == "passed"
    assert res.install_sent is True
    assert res.before == BASE_INSTALLED
    assert res.after == {**BASE_INSTALLED, "examplepkg": "1.2.3"}
    assert res.manifest_restored is None
    assert res.artifacts == {"examplepkg": WHEEL}


@pytest.mark.parametrize(
    "info",
    [{"url": 7}, {"url": None}, "https://x.example/a.whl", {"no_url": "x"}, None],
)
def test_artifacts_omit_anything_but_a_string_url(info):
    """I6: download_info.url is taken only when it is a str; anything else is omitted.
    0002 (amended 2026-12-05, B5): without a checked file nothing is installed."""
    s = Script()
    body = {"version": "1", "install": [{"metadata": {"name": "examplepkg", "version": "1.2.3"}}]}
    if info is not None:
        body["install"][0]["download_info"] = info
    s.result("plan", ok(json.dumps(body).encode())).stop_after("fp_after_plan")
    res, r = run(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision is not None and res.decision.verdict == "refuse"
    assert step(res, "artifact_check").ok is False
    assert res.artifacts == {}
    assert not any("install" in c.argv and "--dry-run" not in c.argv for c in r.calls)


def test_rollback_facts_when_verify_fails():
    """I6: failed at verify: the install was sent, the after-read is kept, restore verified."""
    after = {**BASE_INSTALLED, "examplepkg": "1.2.2"}
    s = Script().result("verify_install", fp(installed=after))
    s.drop("pin_read", "pin_write", "manifest_reread")
    s.insert_after("pip_check_after", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(OLD_TEXT)))
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.install_sent is True
    assert res.before == BASE_INSTALLED
    assert res.after == after
    assert res.manifest_restored is True


def test_rollback_facts_when_restore_not_verified():
    """I6: a restore that could not be verified is manifest_restored False."""
    s = Script().result("verify_install", fp(installed=BASE_INSTALLED))
    s.drop("pin_read", "pin_write", "manifest_reread")
    s.insert_after("pip_check_after", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(NEW_TEXT)))
    res, _ = run(s)
    assert res.manifest_restored is False


@pytest.mark.parametrize("outcome", [UNREACH, TIMED_OUT])
def test_install_sent_even_when_install_never_answered(outcome):
    """I6: handed to the runner = sent, even on timeout/unreachable; after unread = None."""
    s = Script().result("install", outcome).result("verify_install", UNREACH)
    s.drop("pin_read", "pin_write", "manifest_reread", "pip_check_after")
    s.insert_after("verify_install", "restore", (s.c.restore(), OWNER, UNREACH))
    res, _ = run(s)
    assert res.install_sent is True
    assert res.after is None
    assert res.manifest_restored is False


def test_rollback_facts_on_unexpected_exception_at_install():
    """I6: an exception raised by the runner for the install still counts as sent."""
    s = Script()
    keys = [k for k, _ in s.items]
    i = keys.index("install")
    entries = [e for _, e in s.items[:i]] + [dict(s.items)["marker_cleanup"]]
    r = _RaisingRunner(with_uid(entries), at=i + 1)
    res = apply_pip(r, mk_tree(), mk_row(), good_fetcher(), NOW, 24, Waivers(), TAG)
    assert res.outcome == "failed"
    assert res.install_sent is True
    assert res.before == BASE_INSTALLED
    assert res.after is None
    assert res.manifest_restored is None


def test_rollback_facts_before_any_write():
    """I6: nothing sent; before is empty when the fingerprint never ran."""
    s = Script().result("backup_check", ok(rc=0)).stop_after("backup_check")
    res, _ = run(s)
    assert res.install_sent is False
    assert res.before == BASE_INSTALLED
    assert res.after is None and res.manifest_restored is None
    c = Cmd()
    s = Script()
    s.items = [("p1", (c.probe("venv"), OWNER, UNREACH))]
    res, _ = run(s)
    assert res.install_sent is False and res.before == {} and res.artifacts == {}


# ---------------------------------------------------------------- plan 3 task 2: owner by uid


def _preview(r, f=None, tree=None):
    from autohotfix.lanes.pip import preview_pip

    return preview_pip(r, tree or mk_tree(), mk_row(), f or FakeFetcher(), NOW, 24, Waivers())


ROOT_WANT = "tree owner is root: package work never runs as root (decision 0012)"
CANNOT = f"cannot resolve tree owner {OWNER}"


@pytest.mark.parametrize("out", [b"0\n", b"0", b" 0 \n"])
def test_uid_0_under_another_name_is_refused_before_any_other_call(out):
    """0012: a non-root name whose uid is 0 is root. Refused after the uid lookup, before any
    other call, as did_not_run, in apply, preview and plan."""
    f = FakeFetcher()
    r = FakeRunner([uid_entry(res=ok(out))])
    res = apply_pip(r, mk_tree(), mk_row(), f, NOW, 24, Waivers(), TAG)
    r.assert_done()
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert res.decision is None and res.backups == () and res.install_sent is False
    assert res.steps[-1].name == "owner" and res.steps[-1].detail == ROOT_WANT
    assert f.calls == []
    r = FakeRunner([uid_entry(res=ok(out))])
    res = _preview(r, f)
    r.assert_done()
    assert res.outcome == "did_not_run" and res.steps[-1].detail == ROOT_WANT
    r = FakeRunner([uid_entry(res=ok(out))])
    with pytest.raises(PlanFailed) as ei:
        plan_pip(r, mk_tree(), mk_row())
    r.assert_done()
    assert ei.value.result.outcome == "did_not_run"
    assert ei.value.result.steps[-1].detail == ROOT_WANT


@pytest.mark.parametrize(
    "outcome",
    [
        Result(1, b"", b"id: 'appowner': no such user\n"),
        ok(b""),
        ok(b"appowner\n"),
        ok(b"-1\n"),
        ok(b"1001\n0\n"),
        ok(b"\xff\n"),
        ok("١٠".encode()),  # non-ASCII digits are not a uid
        TIMED_OUT,
        UNREACH,
        PermissionError("denied"),
        _Boom("ssh binary missing"),
    ],
)
def test_uid_lookup_failure_is_did_not_run(outcome):
    """0012/0021: an owner that cannot be resolved is did_not_run before any other call; an
    unexpected exception there never escapes."""
    for mode in ("apply", "preview", "plan"):
        r = FakeRunner([uid_entry(res=outcome)])
        if mode == "apply":
            res = apply_pip(r, mk_tree(), mk_row(), FakeFetcher(), NOW, 24, Waivers(), TAG)
        elif mode == "preview":
            res = _preview(r)
        else:
            with pytest.raises(PlanFailed) as ei:
                plan_pip(r, mk_tree(), mk_row())
            res = ei.value.result
        r.assert_done()
        assert res.outcome == "did_not_run", mode
        assert res.all_checks_ran is False
        assert res.steps[-1].name == "owner" and res.steps[-1].detail == CANNOT


def test_literal_root_owner_makes_no_uid_call():
    """0012: the literal-root fast path stays: no runner call at all, plan_pip included."""
    r = FakeRunner([])
    with pytest.raises(PlanFailed) as ei:
        plan_pip(r, _root_tree(), mk_row())
    assert r.calls == []
    assert ei.value.result.steps[-1].detail == ROOT_WANT


def test_uid_lookup_is_first_and_runs_as_the_ssh_user():
    """0012/0043: the lookup is one argv, owner its own element after --, no as_user."""
    _res, r = run(Script())
    assert r.calls[0].argv == ["id", "-u", "--", OWNER]
    assert r.calls[0].as_user is None


def test_lane_result_is_explicitly_unhashable():
    """LaneResult holds dicts: hashing it is a TypeError by declaration, not by accident."""
    lr = LaneResult("passed", True, None, (), (), ())
    assert LaneResult.__hash__ is None
    with pytest.raises(TypeError):
        hash(lr)


def test_pip_package_modules_stay_small():
    """Plan 3 task 2: the pip lane is a package; no module is over ~250 lines."""
    from pathlib import Path

    import autohotfix.lanes.pip as pkg

    root = Path(pkg.__file__).parent
    assert Path(pkg.__file__).name == "__init__.py"
    for p in root.glob("*.py"):
        assert len(p.read_text().splitlines()) <= 260, p


# ------------------------------------------------- plan 3 task 3: refuse unsyncable pins (0010)


def _precheck_script(text, *, stop=True):
    """A script whose manifest is `text` through the preview and the pre-check read."""
    s = Script()
    s.result("fp_before", fp(text)).result("fp_after_plan", fp(text)).result("pre_read", ok(text))
    if stop:
        s.stop_after("pre_read")
    return s


def _refused(res, r, reason):
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is True
    d = res.decision
    assert d is not None and d.verdict == "refuse" and d.reason == reason
    assert d.eligible_at is None
    assert d.changes == (Change("examplepkg", "1.2.0", "1.2.3"),)
    st = step(res, "pin_precheck")
    assert st.ok is False and st.detail == reason
    assert res.backups == () and res.install_sent is False
    assert [c.argv[0] for c in r.calls if c.argv[0] in ("cp", "tee", "touch")] == []


def test_hash_pin_of_a_changed_package_is_refused_before_backup():
    text = b"examplepkg==1.2.0 --hash=sha256:" + b"a" * 64 + b"\n"
    res, r = run(_precheck_script(text))
    _refused(res, r, step(res, "pin_precheck").detail)
    assert step(res, "pin_precheck").detail.startswith("manifest: examplepkg: cannot safely edit")
    assert r.calls[-1].argv == Cmd().cat_man() and r.calls[-1].as_user == OWNER


def test_multi_line_pin_is_refused_before_backup():
    text = b"examplepkg==1.2.0 \\\n    --hash=sha256:abc\n"
    res, _ = run(_precheck_script(text))
    assert res.decision.verdict == "refuse"
    assert step(res, "pin_precheck").detail.startswith("manifest: examplepkg: cannot safely edit")
    assert res.all_checks_ran is True and res.outcome == "did_not_run"


def test_pinned_on_two_lines_is_refused_before_backup():
    text = b'examplepkg==1.2.0; python_version<"3.9"\nexamplepkg==1.1.0; python_version>="3.9"\n'
    res, _ = run(_precheck_script(text))
    assert res.decision.verdict == "refuse"
    assert "more than one line" in step(res, "pin_precheck").detail


def test_include_and_unpinned_change_is_refused_naming_the_include():
    text = b"flask==3.0.0\n-r base.txt\n"
    res, r = run(_precheck_script(text))
    _refused(
        res,
        r,
        "manifest: examplepkg may be pinned in an included file (-r base.txt), "
        "which v1 does not edit",
    )


def test_constraint_include_is_refused_too():
    text = b"--constraint=c.txt\nflask==3.0.0\n"
    res, _ = run(_precheck_script(text))
    assert "(--constraint=c.txt)" in step(res, "pin_precheck").detail


def test_include_with_the_change_pinned_in_the_main_file_proceeds():
    text = b"-r base.txt\nexamplepkg==1.2.0\n"
    new = b"-r base.txt\nexamplepkg==1.2.3\n"
    s = Script()
    s.result("fp_before", fp(text)).result("fp_after_plan", fp(text)).result("pre_read", ok(text))
    s.result("backup_verify", ok(text))
    s.result("verify_install", fp(text, {**BASE_INSTALLED, "examplepkg": "1.2.3"}))
    s.result("pin_read", ok(text))
    s.set("pin_write", (s.c.tee(), OWNER, ok(new), new))
    s.result("manifest_reread", ok(new))
    res, _ = run(s)
    assert res.outcome == "passed"
    assert step(res, "pin_precheck").ok is True


def test_unpinned_change_without_an_include_proceeds():
    text = b"examplepkg>=1.0\n"
    s = Script()
    s.result("fp_before", fp(text)).result("fp_after_plan", fp(text)).result("pre_read", ok(text))
    s.result("backup_verify", ok(text))
    s.result("verify_install", fp(text, {**BASE_INSTALLED, "examplepkg": "1.2.3"}))
    s.result("pin_read", ok(text)).drop("pin_write")
    s.result("manifest_reread", ok(text))
    res, _ = run(s)
    assert res.outcome == "passed"


@pytest.mark.parametrize("outcome", ["rc", "timeout", "unreachable"])
def test_unreadable_manifest_is_did_not_run(outcome):
    e = (Cmd().cat_man(), OWNER, {"rc": Result(1, b"", b"cat: denied"), "timeout": TIMED_OUT,
                                  "unreachable": UNREACH}[outcome])  # fmt: skip
    s = Script().set("pre_read", e).stop_after("pre_read")
    res, _ = run(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert step(res, "pin_precheck").ok is False
    assert res.backups == ()


def test_manifest_that_is_not_utf8_is_did_not_run():
    s = Script().result("pre_read", ok(b"examplepkg==1.2.0\n\xff\xfe\n")).stop_after("pre_read")
    res, _ = run(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert "UTF-8" in step(res, "pin_precheck").detail


def test_preview_shows_the_same_refusal():
    text = b"examplepkg==1.2.0 --hash=sha256:" + b"a" * 64 + b"\n"
    s = _precheck_script(text)
    r = FakeRunner(with_uid([e for _, e in s.items]))
    res = _preview(r, good_fetcher())
    r.assert_done()
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision.verdict == "refuse"
    assert res.decision.reason.startswith("manifest: examplepkg")
    assert step(res, "pin_precheck").ok is False


# ------------------------------- plan 3 task 4: blocked by another package's range (0009, 0020)


def blocked_out(*entries):
    return ok(json.dumps({"blocked": [list(e) for e in entries]}).encode() + b"\n")


def report_req(*pkgs):
    """pip --report with metadata.requires_dist given per package (None = key absent)."""
    items = []
    for n, v, req in pkgs:
        md = {"name": n, "version": v}
        if req is not None:
            md["requires_dist"] = req
        items.append({"metadata": md})
    return ok(json.dumps({"version": "1", "install": items}).encode())


def test_blocked_by_an_installed_range_is_held_before_any_write():
    """0009: an installed package whose range excludes the target holds the row."""
    s = Script().result("dependents", blocked_out(("examplepkg", "otherapp", "4.1.0", "<1.2.3")))
    s.stop_after("fp_after_plan")
    res, r = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is True
    d = res.decision
    assert d.verdict == "held_upstream"  # decision 0081
    assert d.reason == "blocked by otherapp 4.1.0 requires examplepkg<1.2.3"
    assert d.changes == (Change("examplepkg", "1.2.0", "1.2.3"),)
    assert step(res, "dependents").detail == "otherapp 4.1.0 requires examplepkg<1.2.3"
    assert res.backups == () and res.install_sent is False
    call = next(c for c in r.calls if DEPENDENTS_SNIPPET in c.argv)
    assert call.as_user == OWNER


def test_blocked_by_several_names_the_first_and_counts_the_rest():
    s = Script().result(
        "dependents",
        blocked_out(
            ("examplepkg", "alphaapp", "1.0", ">=1.0,<1.2"),
            ("examplepkg", "betaapp", "2.0", "<1.2.1"),
            ("examplepkg", "gammaapp", "3.0", "==1.2.0"),
        ),
    )
    s.stop_after("fp_after_plan")
    res, _ = run(s)
    assert res.decision.verdict == "held_upstream"  # decision 0081
    assert res.decision.reason == "blocked by alphaapp 1.0 requires examplepkg>=1.0,<1.2 (+2 more)"


@pytest.mark.parametrize(
    "out",
    [
        Result(3, b"", b"no pip._vendor.packaging"),
        Result(4, b"", b"boom"),
        ok(b"garbage\n"),
        ok(b'{"blocked": [["examplepkg"]]}\n'),
        UNREACH,
        TIMED_OUT,
    ],
)
def test_dependents_snippet_failure_is_did_not_run(out):
    """0021: the range check produced no verdict: did_not_run before any write."""
    s = Script().result("dependents", out).drop("pip_check_before", "provenance")
    s.stop_after("fp_after_plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False
    assert res.decision is None
    assert step(res, "dependents").ok is False
    assert step(res, "fingerprint_after_plan").ok is True  # 0015: still proven write-free
    assert res.backups == ()


def test_dependents_gets_new_requires_of_changed_packages_only():
    """A changed package uses its new requires_dist; a newly added one is in targets only."""
    rep = report_req(
        ("examplepkg", "1.2.3", ["helperlib>=2", 'fastlib; extra == "fast"']),
        ("helperlib", "2.1", None),
        ("brandnew", "0.5", ["examplepkg<9"]),
    )
    inst = {**BASE_INSTALLED, "helperlib": "2.0"}
    s = Script().result("plan", rep).result("fp_before", fp(installed=inst))
    s.result("fp_after_plan", fp(installed=inst)).drop("pip_check_before", "provenance")
    s.stop_after("fp_after_plan")
    targets = {"brandnew": "0.5", "examplepkg": "1.2.3", "helperlib": "2.1"}
    replaced = {"examplepkg": ["helperlib>=2", 'fastlib; extra == "fast"'], "helperlib": []}
    s.set("dependents", (s.c.dependents(targets, replaced), OWNER, Result(3, b"", b"x")))
    res, _ = run(s)  # the FakeRunner asserted the exact argument
    assert res.outcome == "did_not_run"


@pytest.mark.parametrize("req", ["helperlib>=2", [1], {"a": 1}, [None]])
def test_requires_dist_of_the_wrong_type_is_a_plan_failure(req):
    s = Script().result("plan", report_req(("examplepkg", "1.2.3", req))).stop_after("plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False
    assert "pip report unreadable" in step(res, "plan").detail


@pytest.mark.parametrize("out", [Result(2, b"", b"usage"), UNREACH, TIMED_OUT])
def test_baseline_pip_check_failure_is_did_not_run(out):
    s = Script().result("pip_check_before", out).drop("provenance").stop_after("fp_after_plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False
    assert step(res, "dependency_baseline").ok is False
    assert step(res, "fingerprint_after_plan").ok is True


def test_baseline_with_existing_problems_is_recorded_not_refused():
    line = b"oldapp 1.0 has requirement examplepkg<1.0, but you have examplepkg 1.2.0.\n"
    s = Script().result("pip_check_before", ok(line, rc=1))
    s.result("pip_check_after", ok(line, rc=1))
    res, _ = run(s)
    assert res.outcome == "passed"
    assert res.all_checks_ran is True
    assert step(res, "dependency_baseline").detail == "1 existing problem"
    assert step(res, "dependency_check").ok is True


def test_new_pip_check_line_after_install_fails_the_row():
    """0020: the install introduced breakage -> failed; later steps still run."""
    new = b"otherapp 4.1.0 has requirement examplepkg<1.2.3, but you have examplepkg 1.2.3.\n"
    s = Script().result("pip_check_after", ok(new, rc=1))
    s.drop("pin_read", "pin_write", "manifest_reread")
    s.insert_after("pip_check_after", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(OLD_TEXT)))
    res, r = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is True
    st = step(res, "dependency_check")
    assert st.ok is False
    assert st.detail == "new: " + new.decode().strip()
    names = [x.name for x in res.steps]
    assert names.index("dependency_check") == names.index("verify_install") + 1
    assert "pin_read" not in names and "pin_write" not in names and "pin_verify" not in names
    assert not any(c.argv == s.c.tee() for c in r.calls)
    assert step(res, "restore_manifest").ok is True and res.manifest_restored is True
    assert names[-2:] == ["root_drift", "marker_cleanup"]


def test_preexisting_line_only_passes_even_with_trailing_whitespace():
    line = "oldapp 1.0 has requirement examplepkg<1.0, but you have examplepkg 1.2.0."
    s = Script().result("pip_check_before", ok((line + "  \n").encode(), rc=1))
    s.result("pip_check_after", ok((line + "\n").encode(), rc=1))
    res, _ = run(s)
    assert res.outcome == "passed"
    assert step(res, "dependency_check").detail == "no new problems (1 existing)"


def test_a_problem_that_went_away_is_fine():
    line = b"oldapp 1.0 has requirement examplepkg>=1.2.3, but you have examplepkg 1.2.0.\n"
    s = Script().result("pip_check_before", ok(line, rc=1))
    res, _ = run(s)
    assert res.outcome == "passed"
    assert step(res, "dependency_check").detail == "no new problems"


@pytest.mark.parametrize("out", [Result(2, b"", b"usage"), UNREACH, TIMED_OUT])
def test_dependency_check_that_did_not_run_fails_incomplete(out):
    """Could not run -> no pin sync either; the manifest is restored as for a verify failure."""
    s = Script().result("pip_check_after", out)
    s.drop("pin_read", "pin_write", "manifest_reread")
    s.insert_after("pip_check_after", "restore", (s.c.restore(), OWNER, ok()))
    s.insert_after("restore", "restore_read", (s.c.cat_man(), OWNER, ok(OLD_TEXT)))
    res, r = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is False
    assert step(res, "dependency_check").ok is False
    assert not any(c.argv == s.c.tee() for c in r.calls)
    assert res.manifest_restored is True


def test_proof_of_no_write_comes_after_every_preview_read():
    """0015: the after fingerprint is the last target read before registry/decide, so it covers
    the range check and the pip check baseline too."""
    s = Script().result("fp_after_plan", fp(mtime=1_700_000_000_000_000_002))
    s.stop_after("fp_after_plan")
    res, _ = run(s)
    assert res.outcome == "failed"
    names = [x.name for x in res.steps]
    assert names[-4:] == [
        "dependents", "dependency_baseline", "provenance_read", "fingerprint_after_plan",
    ]  # fmt: skip
    assert step(res, "fingerprint_after_plan").detail == "preview changed the target"


def test_preview_runs_the_range_check_and_baseline_too():
    s = Script().result("dependents", blocked_out(("examplepkg", "otherapp", "4.1.0", "<1.2.3")))
    s.stop_after("fp_after_plan")
    r = s.runner()
    res = _preview(r, good_fetcher())
    r.assert_done()
    assert res.outcome == "did_not_run"
    assert res.decision.verdict == "held_upstream"  # decision 0081


# --------------------- fix round 2: a failed read after the dry run still gets the proof (0015)

CHANGED = fp(mtime=1_700_000_000_000_000_009)


def test_dependents_rc4_and_a_changed_target_is_failed():
    s = Script().result("dependents", Result(4, b"", b"dependents check failed"))
    s.drop("pip_check_before", "provenance").result("fp_after_plan", CHANGED).stop_after(
        "fp_after_plan"
    )
    res, _ = run(s)
    assert res.outcome == "failed"
    assert res.all_checks_ran is False
    assert step(res, "dependents").ok is False
    assert step(res, "fingerprint_after_plan").detail == "preview changed the target"


def test_baseline_unreachable_and_unchanged_is_did_not_run_with_the_baseline_reason():
    s = Script().result("pip_check_before", UNREACH).drop("provenance").stop_after("fp_after_plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False
    assert res.decision is None
    base = step(res, "dependency_baseline")
    assert base.ok is False and "unreachable" in base.detail
    assert step(res, "fingerprint_after_plan").detail == "unchanged"


def test_dependents_unexpected_exception_and_a_changed_target_is_failed():
    s = Script().result("dependents", RuntimeError("snippet runner exploded"))
    s.drop("pip_check_before", "provenance").result("fp_after_plan", CHANGED).stop_after(
        "fp_after_plan"
    )
    res, _ = run(s)
    assert res.outcome == "failed"
    assert "snippet runner exploded" in step(res, "unexpected_error").detail
    assert step(res, "fingerprint_after_plan").detail == "preview changed the target"


def test_unreadable_proof_after_a_failed_read_is_did_not_run():
    s = Script().result("dependents", Result(4, b"", b"x")).drop("pip_check_before", "provenance")
    s.result("fp_after_plan", UNREACH).stop_after("fp_after_plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run"
    assert res.all_checks_ran is False


# ---------------------------------------------------------------- plan 4 task 4: output cap

BIG = Result(0, b"x", b"", False, True)


def test_overflowing_manifest_read_is_did_not_run():
    """0021: output past the runner's cap is a check that could not run, never a truncated read."""
    from autohotfix.lanes._common import _Lane

    r = FakeRunner([(["cat", "--", f"{TREE_PATH}/requirements.txt"], OWNER, BIG)])
    lane = _Lane(r, mk_tree())
    assert lane.read("manifest", lane.man) is None
    r.assert_done()
    assert lane.incomplete is True
    assert lane.steps[-1].name == "manifest" and not lane.steps[-1].ok
    assert lane.steps[-1].detail == "output larger than the cap"


def test_overflowing_check_false_call_is_a_failed_step_not_a_miss():
    from autohotfix.lanes._common import _Lane

    r = FakeRunner([(["true"], OWNER, BIG)])
    lane = _Lane(r, mk_tree())
    assert lane.call("x", ["true"], check=False) is None
    assert lane.incomplete is False and lane.failed is True
    assert lane.steps[-1].detail == "output larger than the cap"


def test_overflowing_uid_lookup_is_an_unresolved_owner():
    from autohotfix.lanes._common import _Lane

    r = FakeRunner([(["id", "-u", "--", OWNER], None, Result(0, b"1001\n", b"", False, True))])
    lane = _Lane(r, mk_tree())
    assert lane.owner_ok() is False
    assert lane.steps[-1].detail == CANNOT
