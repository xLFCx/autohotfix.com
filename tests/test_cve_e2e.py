# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The vulnerability lane end to end through the real `run`, `explain` and `lane pip` CLI
paths, with no network (decisions 0064, 0065, 0066; the no-network rule of decision 0041).

One host with one pip tree is set up with `init`, bootstrapped and signed off with
`proposals add` + `proposals approve`. `examplelib` is direct; `examplecore` is transitive and
vulnerable to GHSA-aaaa-bbbb-cccc (CVE-2099-0001), fixed in a release 3 h old. The REAL pip
lane runs every preview, install and pin sync against `Venv`, a stateful argv-keyed runner
(tests/inventory/test_run.py HostFake answering with the tests/lanes/test_pip_lane.py command
builders and outputs). OSV is the fake fetcher of tests/engine/test_run_cve.py, injected
through `_cli_run._ctx`. Every clock is injected.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from autohotfix import _cli_run, cli
from autohotfix.approve import bootstrap
from autohotfix.lanes._snippets import DEPENDENTS_SNIPPET, METADATA_SNIPPET
from autohotfix.state import store as store_mod
from autohotfix.state.store import Store
from tests.engine.test_run import Env, _doc, _host
from tests.engine.test_run_cve import CVE, GHSA, GHSA_LABEL, FakeOsv, _body, _fixed
from tests.inventory.test_run import HostFake
from tests.lanes.test_pip_lane import (
    CHECK_CLEAN,
    NOT_BLOCKED,
    OWNER,
    PIP_ENV,
    Cmd,
    FakeFetcher,
    fp,
    meta_out,
    ok,
    pypi_body,
    report,
    url,
)

T0 = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)  # inside the host's 10:00-14:00 window
OLD = (T0 - timedelta(days=10)).isoformat()
FIX_AT = (T0 - timedelta(hours=3)).isoformat()  # the fix is 3 h old: young (24 h floor)
HOST, ADDR, TREE = "web1", "192.0.2.10", "/srv/app"
LIB, CORE, CORE_FIX = "examplelib", "examplecore", "2.0.1"
MANIFEST = b"examplelib==1.0.0\n"  # examplecore is not named: it is transitive
C = Cmd(tree_path=TREE)
PIP = [*PIP_ENV, C.py, "-I", "-B", "-m", "pip", "install", "--dry-run", "--quiet"]
INSTALL = [*PIP_ENV, C.py, "-I", "-m", "pip", "install", "--no-deps"]
TOOLS = ("systemctl", "ss", "curl", "timeout", "cat", "find")  # run_change's preflight


def _reqs(argv: list[str]) -> list[tuple[str, str]]:
    return [tuple(a.split("==")) for a in argv if "==" in a]  # type: ignore[misc]


class Venv(HostFake):
    """A pip venv at TREE: answers the lane's commands from its state (installed versions,
    manifest bytes, files) and changes that state on cp / touch / install / tee / rm. Any
    other argv fails the test (HostFake)."""

    def __init__(self) -> None:
        static = {("id", "-u", "--", OWNER): ok(b"1001\n"), tuple(C.probe("venv")): ok(),
                  tuple(C.pip_check()): CHECK_CLEAN}  # fmt: skip
        for t in TOOLS:
            static[("sh", "-c", 'command -v "$1"', "sh", t)] = ok()
        super().__init__(static)
        self.installed = {LIB: "1.0.0", CORE: "2.0.0"}
        self.manifest = MANIFEST
        self.files: dict[str, bytes] = {}
        self.users: list[tuple[str, str | None]] = []

    def run(self, argv, *, as_user=None, input=None, timeout=120.0, home=None):
        a = list(argv)
        self.users.append((a[0], as_user))
        if a == C.fingerprint():
            return fp(self.manifest, self.installed)
        if a[:2] == ["cat", "--"]:
            body = self.manifest if a[2] == C.man else self.files.get(a[2])
            return ok(body) if body is not None else ok(rc=1)
        if a[: len(PIP)] == PIP:
            return report(*_reqs(a))
        if a[:5] == [C.py, "-I", "-B", "-c", DEPENDENTS_SNIPPET]:
            return NOT_BLOCKED
        if a[:2] == ["test", "-e"]:
            return ok(rc=0 if a[2] in self.files else 1)
        if a[:3] == ["cp", "-p", "--"]:
            src = self.manifest if a[3] == C.man else self.files[a[3]]
            if a[4] == C.man:
                self.manifest = src
            else:
                self.files[a[4]] = src
            return ok()
        if a[:2] == ["touch", "--"]:
            self.files[a[2]] = b""
            return ok()
        if a[: len(INSTALL)] == INSTALL:  # the versions are in the hashes file (-r <file>)
            body = self.files[a[-1]].decode()
            self.installed.update(_reqs([ln.split(" ", 1)[0] for ln in body.splitlines()]))
            return ok()
        if a[:4] == C.tee_hashes()[:4]:  # the owner's hashes file (noclobber write)
            self.files[a[-1]] = input
            return ok()
        if a[:5] == [C.py, "-I", "-B", "-c", METADATA_SNIPPET]:  # PyPI copies (B5 review R1)
            have = {n: self.installed[n] for n in json.loads(a[5]) if n in self.installed}
            return meta_out(**have)
        if a == C.sources():
            return ok()
        if a == C.tee():
            self.manifest = input
            return ok(input)
        if a[:3] == ["find", TREE, "-xdev"]:
            return ok()
        if a[:3] == ["rm", "-f", "--"]:
            self.files.pop(a[3], None)
            return ok()
        return super().run(argv, as_user=as_user, input=input, timeout=timeout, home=home)


def _pypi(lib: dict[str, str], core: dict[str, str]) -> FakeFetcher:
    """PyPI: the project bodies `run` reads and the per-release bodies the lane reads."""
    out: dict = {}
    for name, versions in ((LIB, lib), (CORE, core)):
        out[f"https://pypi.org/pypi/{name}/json"] = _body(versions)
        for v, at in versions.items():
            out[url(name, v)] = pypi_body(name, v, at)
    return FakeFetcher(out)


def test_cve_end_to_end(tmp_path, monkeypatch, capsys):
    """decisions 0064, 0065, 0066 (0041: no network): a young transitive fix is a `wait` row
    with the waive-age command, `explain --vulnerable` shows it, `lane pip --waive-age`
    installs it through the real lane with who and why recorded, the next run has no row for
    it, an OSV failure is did_not_run for the tree while the direct update still applies, and
    no POST body carries more than ecosystem, name and version."""
    state, cfg, keys, kh = (tmp_path / n for n in ("state.db", "cfg", "keys", "kh"))
    clock = {"now": T0}
    monkeypatch.setattr(store_mod, "_now", lambda: clock["now"].isoformat(timespec="microseconds"))
    monkeypatch.setattr(cli, "_now", lambda: clock["now"])

    def cli_(*argv: str) -> tuple[int, str]:
        code = cli.main(list(argv))
        return code, capsys.readouterr().out

    base = ["--state", str(state), "--config-dir", str(cfg)]

    # 1. init, bootstrap, sign the host off: one pip tree, no units
    assert cli_("init", *base, "--by", "alice")[0] == 0
    host = _host(HOST, ADDR, [TREE])
    host["approved"] = False
    s = Store(state)
    try:
        bootstrap(cfg, _doc(hosts=[host]), "alice", s)
    finally:
        s.close()
    code, out = cli_("proposals", "add", *base, "--by", "alice", "--path",
                     f"hosts[{HOST}].approved", "--value", "true", "--reason", "e2e")  # fmt: skip
    assert code == 0
    pid = out.split()[1]
    assert cli_("proposals", "approve", *base, "--base-version", "1", "--by", "alice", pid)[0] == 0
    keys.mkdir()
    (keys / f"host-{HOST}.key").write_text("k")
    (keys / f"host-{HOST}.key").chmod(0o600)

    venv = Venv()
    osv = FakeOsv()
    osv.hits[(CORE, "2.0.0")] = [GHSA]
    osv.docs[GHSA] = _fixed(GHSA, CORE, CORE_FIX, CVE)
    pypi = {"f": _pypi({"1.0.0": OLD}, {"2.0.0": OLD, CORE_FIX: FIX_AT})}
    (tmp_path / "fakes").mkdir()
    fns = Env(tmp_path / "fakes", _doc())  # apt / stale / reboot / prune fakes only
    real_ctx = _cli_run._ctx

    def ctx(a):
        e = fns.ctx()
        return replace(
            real_ctx(a),
            make_runner=lambda h, k, known: venv,
            fetchers={"pip": pypi["f"], "npm": pypi["f"]},
            osv_fetcher=osv,
            now=lambda: clock["now"],
            sleep=lambda s: None,
            clock=lambda: 0.0,
            probe=e.probe,
            apt=e.apt,
            stale=e.stale,
            reboot=e.reboot,
            prune=e.prune,
            lock_timeout_s=0.0,
        )  # fmt: skip (real lanes + change)

    monkeypatch.setattr(_cli_run, "_ctx", ctx)
    monkeypatch.setattr(cli, "_make_runner", lambda h, k, known: venv)
    monkeypatch.setattr(cli, "_make_fetcher", lambda max_bytes=None: pypi["f"])
    monkeypatch.setattr(cli, "_sleep", lambda s: None)
    run_argv = ["run", *base, "--keys-dir", str(keys), "--known-hosts", str(kh)]

    # 2. run: the transitive fix is young, so `wait` with the waive-age command
    code, out = cli_(*run_argv)
    doc = json.loads(out)
    assert code == 0, doc
    rows = {(r["tree"], r["name"]): r for r in doc["rows"]}
    core = rows[(TREE, CORE)]
    assert (core["status"], core["target"], core["vulns"]) == ("wait", CORE_FIX, [GHSA_LABEL])
    cmd = f"autohotfix lane pip --host {HOST} --tree {TREE} --pkg {CORE}=={CORE_FIX} --waive-age"
    assert cmd in core["why"] and "(decision 0066)" in core["why"], core
    assert doc["changes"] == [] and venv.installed[CORE] == "2.0.0"
    code, out = cli_("explain", *base, "--vulnerable")
    assert code == 0
    ((host_, tree_, name, vulns),) = [(r["host"], r["tree"], r["name"], r["vulns"])
                                      for r in json.loads(out)["rows"]]  # fmt: skip
    assert (host_, tree_, name, vulns) == (HOST, TREE, CORE, [GHSA_LABEL])

    # 3. a person waives the age floor for this one row: the real lane installs it
    clock["now"] = T0 + timedelta(minutes=10)
    code, out = cli_("lane", "pip", *base, "--host", HOST, "--tree", TREE, "--pkg",
                     f"{CORE}=={CORE_FIX}", "--keys-dir", str(keys), "--known-hosts", str(kh),
                     "--waive-age", "--by", "admin", "--reason", CVE)  # fmt: skip
    assert code == 0, out
    assert json.loads(out)["outcome"] == "passed"
    assert venv.installed == {LIB: "1.0.0", CORE: CORE_FIX}
    assert venv.manifest == MANIFEST  # the transitive package is not pinned: nothing synced
    ((bak, kept),) = venv.files.items()  # the marker was removed; the backup stays
    assert bak.startswith(f"{C.man}.bak.20261128-cli-") and kept == MANIFEST
    s = Store(state)
    try:
        lane_rows = [r for r in s.ledger() if r.kind in ("change_started", "change_pip")]
    finally:
        s.close()
    assert [r.kind for r in lane_rows] == ["change_started", "change_pip"]
    for r in lane_rows:
        w = r.payload["waivers"]
        assert (w["waive_age"], w["by"], w["reason"]) == (True, "admin", CVE), r.payload
        assert (w["allow_new"], w["allow_major"]) == (False, False)

    # 4. the next run: examplecore is at the fix and OSV has nothing for it: no row
    clock["now"] = T0 + timedelta(minutes=30)
    code, out = cli_(*run_argv)
    doc = json.loads(out)
    assert code == 0, doc
    assert all(r["name"] != CORE for r in doc["rows"]), doc["rows"]
    assert all(not r.get("vulns") for r in doc["rows"])

    # 5. OSV cannot be read: the tree's check is did_not_run (exit 2), the direct update
    #    still applies through the real lane, and its pin is synced
    clock["now"] = T0 + timedelta(hours=1)
    pypi["f"] = _pypi({"1.0.0": OLD, "1.1.0": OLD}, {"2.0.0": OLD, CORE_FIX: FIX_AT})
    osv.fail = "connection refused"
    code, out = cli_(*run_argv)
    doc = json.loads(out)
    assert code == 2, doc
    (failed,) = [r for r in doc["rows"] if r["status"] == "did_not_run"]
    assert (failed["host"], failed["tree"], failed["name"]) == (HOST, TREE, "")
    assert "vulnerability lookup failed" in failed["why"] and "(decision 0004)" in failed["why"]
    (change,) = doc["changes"]
    assert change["outcome"] == "passed" and change["all_checks_ran"] is True, change
    assert venv.installed == {LIB: "1.1.0", CORE: CORE_FIX}
    assert venv.manifest == b"examplelib==1.1.0\n"

    # 6. only ecosystem, name and version ever left; no host, address or tree string
    assert osv.posts and osv.gets
    for u, body in osv.posts:
        assert u == "https://api.osv.dev/v1/querybatch", u
        assert set(body) == {"queries"}
        for q in body["queries"]:
            assert set(q) == {"package", "version"} and set(q["package"]) == {"ecosystem", "name"}
            assert q["package"]["ecosystem"] == "PyPI" and q["package"]["name"] in (LIB, CORE)
    sent = json.dumps([osv.posts, osv.gets])
    assert all(x not in sent for x in (HOST, ADDR, TREE, OWNER)), sent
    assert osv.gets == [f"https://api.osv.dev/v1/vulns/{GHSA}"]  # one detail per pass memo
    # only the uid lookup, the preflight and the root-drift find ran without the owner
    assert {c for c, u in venv.users if u is None} <= {"id", "sh", "find"}
    assert all(u in (None, OWNER) for _, u in venv.users)
