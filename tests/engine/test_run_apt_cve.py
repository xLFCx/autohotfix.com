# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt packages against OSV in `run_once` (engine/_run_apt_cve.py; decision 0064 amended r1,
r2, r5, r7; decision 0080). The fakes of tests/engine/test_run_apt.py, the fake OSV fetcher of
tests/engine/test_run_cve.py, fake OS-release and source-package probes, a real Store in tmp.
Nothing contacts a host or the network.

The OSV documents are trimmed from the shapes of real `DSA-*`, `DLA-*`, `DEBIAN-CVE-*` and
`USN-*` records (Debian and Ubuntu key them by SOURCE package; DSA/DLA/USN carry their CVEs in
`upstream`, not `aliases`; an unfixed DEBIAN-CVE has an `introduced` with no `fixed`), with
made-up ids.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta

import pytest

from autohotfix.apt.mode import AptMode
from autohotfix.apt.parse import AptUpgrade
from autohotfix.apt.preview import AptRow
from autohotfix.apt.probe import ENV, AptProbeFailed
from autohotfix.apt.sources import QUERY_FORMAT, installed_sources
from autohotfix.config import load_live
from autohotfix.engine import _apt_outcome as ao
from autohotfix.engine import _run_apt, _run_apt_cve
from autohotfix.engine.run import exit_code
from autohotfix.inventory.probes import OsFacts, Section
from autohotfix.lanes.protocol import Installed
from autohotfix.notify import _apt_source as src
from autohotfix.registry.fetch import FetchError
from autohotfix.target.runner import FakeRunner, Result
from tests.engine.test_run import NOW, OLD, Env, _doc, _host
from tests.engine.test_run_apt import DEB, WATCH, FakeApt, _apt_doc
from tests.engine.test_run_cve import CVE, GHSA, GHSA_LABEL, TREE, CveEnv, FakeOsv, _body, _fixed

OSV_URL = "https://api.osv.dev"
FIXED = "3.5.1-2"
UNOFFERED = f"vulnerability DSA-9999-1 fixed in {FIXED}, not offered by this host's apt sources"
OPENSSL = {("openssl", "3.5.1-1"): ("libssl3t64:amd64", "openssl")}
GLIBC = {("glibc", "2.41-12"): ("libc-bin", "libc6:amd64")}


def _affected(eco, name, events):
    return {
        "package": {"ecosystem": eco, "name": name, "purl": f"pkg:deb/debian/{name}?arch=source"},
        "ranges": [{"type": "ECOSYSTEM", "events": events}],
    }


def _record(vid, eco, name, events, cve="CVE-2099-0001"):
    return {
        "id": vid,
        "summary": f"{name} - security update",
        "upstream": [cve],
        "schema_version": "1.7.0",
        "published": "2099-01-01T00:00:00Z",
        "modified": "2099-01-02T00:00:00Z",
        "affected": [_affected(eco, name, events)],
    }


def dsa(fixed=FIXED, eco="Debian:13", name="openssl", vid="DSA-9999-1"):
    return _record(vid, eco, name, [{"introduced": "0"}, {"fixed": fixed}])


def dla(fixed=FIXED, eco="Debian:13", name="openssl", vid="DLA-9999-1"):
    return _record(vid, eco, name, [{"introduced": "0"}, {"fixed": fixed}])


def debian_cve_unfixed(name="glibc", vid="DEBIAN-CVE-2099-0002"):
    return _record(vid, "Debian:13", name, [{"introduced": "0"}], "CVE-2099-0002")


def usn(fixed="3.0.13-0ubuntu3.2", name="openssl", vid="USN-9999-1"):
    doc = _record(vid, "Ubuntu:24.04:LTS", name, [{"introduced": "0"}, {"fixed": fixed}])
    doc["affected"][0]["ecosystem_specific"] = {"binaries": [{"binary_name": "libssl3t64"}]}
    return doc


def _up(name, old="3.5.1-1", new=FIXED):
    return AptUpgrade(name, old, new, "amd64", "Debian:13/stable-security")


def _auto(name, new=FIXED, security="security"):
    return AptRow(_up(name, new=new), "auto", "", DEB.format(name, "3.5.1-1"), security=security)


class AptCve:
    """The fake OS-release and source probes, and the OSV fetcher."""

    def __init__(self, sources=None, os_name="debian-13"):
        self.sources = dict(OPENSSL if sources is None else sources)
        self.os_name = os_name
        self.os_fail: str | None = None
        self.src_fail: Exception | None = None
        self.reads: list[str] = []
        self.osv = FakeOsv()

    def os(self, runner):
        self.reads.append("os")
        if self.os_fail is not None:
            return Section(False, None, self.os_fail)
        return Section(True, OsFacts(self.os_name, "6.12.0-1-amd64", False))

    def src(self, runner):
        self.reads.append("sources")
        if self.src_fail is not None:
            raise self.src_fail
        return self.sources

    def vuln(self, source, version, doc):
        self.osv.hits.setdefault((source, version), []).append(doc["id"])
        self.osv.docs[doc["id"]] = doc

    def fns(self, apt: FakeApt):
        return replace(apt.fns(), os=self.os, sources=self.src)


@pytest.fixture
def mk(tmp_path):
    n = iter(range(1000))

    def make(doc=None, cve=None):
        d = tmp_path / f"env{next(n)}"
        d.mkdir()
        doc = doc or _apt_doc(trees=())  # apt only: no pip tree to scan
        if cve is not None:
            doc["global"]["cve"] = cve
        return Env(d, doc)

    return make


def _run(env, apt: FakeApt, ac: AptCve):
    return env.run(apt=ac.fns(apt), osv_fetcher=ac.osv)


def _apt(rep):
    return [r for r in rep.rows if r.tree == "apt"]


def _outcome(env):
    (row,) = env.rows(ao.KIND)
    return row.payload


def test_one_query_per_source(mk):
    """decision 0064 amended: OSV keys apt data by SOURCE package; two binaries of openssl and
    two of glibc are two queries, one per (source, source version)."""
    env = mk()
    ac = AptCve(OPENSSL | GLIBC)
    _run(env, FakeApt([]), ac)
    ((url, body),) = ac.osv.posts
    assert url == f"{OSV_URL}/v1/querybatch"
    assert [(q["package"]["name"], q["version"]) for q in body["queries"]] == [
        ("glibc", "2.41-12"),
        ("openssl", "3.5.1-1"),
    ]
    assert ac.reads == ["os", "sources"]


def test_request_body_only_eco_name_version(mk):
    """decision 0064 r2 (amended): only {ecosystem, name, version} leaves; the OS release
    travels inside the ecosystem string. No host id, address, path or tree name."""
    env = mk()
    ac = AptCve(OPENSSL)
    ac.vuln("openssl", "3.5.1-1", dsa())
    _run(env, FakeApt([]), ac)
    ((_, body),) = ac.osv.posts
    assert body == {
        "queries": [
            {"package": {"ecosystem": "Debian:13", "name": "openssl"}, "version": "3.5.1-1"}
        ]
    }
    sent = json.dumps(body) + "".join(ac.osv.gets)
    for leak in ("web1", "192.0.2.10", "/srv", "/var", "libssl3t64", "amd64"):
        assert leak not in sent
    assert ac.osv.gets == [f"{OSV_URL}/v1/vulns/DSA-9999-1"]


@pytest.mark.parametrize("mode", ["install", "watch"])
def test_pending_fix_annotates(mk, mode):
    """r7: the fixed version is pending in apt: no extra row, the update row carries the ids.
    The label stays first; the watch why stays intact with the ids at the end."""
    env = mk()
    ac = AptCve()
    ac.vuln("openssl", "3.5.1-1", dsa())
    ac.vuln("openssl", "3.5.1-1", dla(fixed="3.5.1-1+deb13u1", vid="DLA-9999-2"))
    apt = FakeApt([_auto("libssl3t64")], mode=WATCH) if mode == "watch" else FakeApt(
        [_auto("libssl3t64")])  # fmt: skip
    rep = _run(env, apt, ac)
    (row,) = _apt(rep)
    assert row.name == "libssl3t64" and row.vulns == ("DLA-9999-2", "DSA-9999-1")
    assert row.why.startswith("security update; ")
    if mode == "watch":
        assert row.status == "apt_watch"
        assert row.why == (
            "security update; unattended-upgrades will install this (fixes DLA-9999-2, DSA-9999-1)"
        )
    else:
        assert row.status == "apply_now"
        assert "no restart needed; fixes DLA-9999-2, DSA-9999-1; change " in row.why
        assert row.why.endswith(" passed")
    p = _outcome(env)
    assert p["unoffered"] == [] and p["unfixed"] == {}
    assert exit_code(rep) == 0


def test_overdue_why_keeps_its_fixed_string(mk):
    """decision 0080 r3: an overdue watch row keeps the fixed overdue why; the ids follow."""
    env = mk()
    ac = AptCve()
    ac.vuln("openssl", "3.5.1-1", dsa())
    _run(env, FakeApt([_auto("libssl3t64")], mode=WATCH), ac)
    ran = AptMode(True, "unattended-upgrades on", NOW + timedelta(hours=4), None)
    later = NOW + timedelta(hours=5)
    rep = env.run(apt=ac.fns(FakeApt([_auto("libssl3t64")], mode=ran)), osv_fetcher=ac.osv,
                  now=lambda: later)  # fmt: skip
    (row,) = _apt(rep)
    assert row.status == "needs_you"
    assert row.why == f"security update; {_run_apt.OVERDUE_WHY} (fixes DSA-9999-1)"


def test_unoffered_needs_you(mk):
    """r7: a fix exists but no pending row reaches it (no update, or one short of the fix):
    ONE needs_you row (host, "apt", <source>) with the fixed why, no label, and an
    `unoffered` entry for the alert. It is not a pending security update."""
    env = mk()
    ac = AptCve()
    ac.vuln("openssl", "3.5.1-1", dsa())
    short = _auto("libssl3t64", new="3.5.1-1+deb13u0")  # offered, but below the fix
    rep = _run(env, FakeApt([short], mode=WATCH), ac)
    up = next(r for r in _apt(rep) if r.name == "libssl3t64")
    assert "fixes" not in up.why and up.vulns == ()
    (row,) = [r for r in _apt(rep) if r.name == "openssl"]
    assert (row.status, row.why, row.vulns) == ("needs_you", UNOFFERED, ("DSA-9999-1",))
    assert (row.installed, row.target) == ("3.5.1-1", None)
    p = _outcome(env)
    at = p["at"]
    assert p["unoffered"] == [
        {"source": "openssl", "ids": ["DSA-9999-1"], "fixed": FIXED, "first_seen": at}
    ]
    assert [x["name"] for x in p["pending"]] == ["libssl3t64"]  # the update row only
    assert exit_code(rep) == 0  # needs_you is not did_not_run


def test_unoffered_first_seen_carries_over(mk):
    env = mk()
    ac = AptCve()
    ac.vuln("openssl", "3.5.1-1", dsa())
    _run(env, FakeApt([]), ac)
    first = _outcome(env)["unoffered"][0]["first_seen"]
    s = env.store()
    try:
        ao.record(s, "web1", [], NOW.replace(hour=23), {"unoffered": [
            {"source": "openssl", "ids": ["DSA-9999-1"], "fixed": FIXED}], "unfixed": {}})  # fmt: skip
        newest = s.ledger_newest(ao.KIND, 1, host_id="web1")[0].payload
    finally:
        s.close()
    assert newest["unoffered"][0]["first_seen"] == first


def test_unfixed_counted_not_alerted(mk):
    """r7: no known fix (an unfixed DEBIAN-CVE): no row, never alerted, counted per binary."""
    env = mk()
    ac = AptCve(GLIBC)
    ac.vuln("glibc", "2.41-12", debian_cve_unfixed())
    rep = _run(env, FakeApt([]), ac)
    assert _apt(rep) == []
    p = _outcome(env)
    assert p["unoffered"] == [] and p["unfixed"] == {"libc-bin": 1, "libc6:amd64": 1}
    s = env.store()
    try:
        assert src.apt_unoffered(s, _cfg(env), NOW)[0] == {}
    finally:
        s.close()


def test_other_ecosystem_entry_is_not_a_fix(mk):
    """A DLA for another release (Debian:12) does not give a Debian 13 host a fix: no known fix."""
    env = mk()
    ac = AptCve()
    ac.vuln("openssl", "3.5.1-1", dla(eco="Debian:12"))
    rep = _run(env, FakeApt([]), ac)
    assert _apt(rep) == []
    assert _outcome(env)["unfixed"] == {"libssl3t64:amd64": 1, "openssl": 1}


def test_ubuntu_usn(mk):
    """Ubuntu 24.04: ecosystem `Ubuntu:24.04:LTS`; a USN fix not pending is unoffered."""
    env = mk()
    ac = AptCve({("openssl", "3.0.13-0ubuntu3.1"): ("libssl3t64:amd64",)}, "ubuntu-24.04")
    ac.vuln("openssl", "3.0.13-0ubuntu3.1", usn())
    rep = _run(env, FakeApt([]), ac)
    ((_, body),) = ac.osv.posts
    assert body["queries"][0]["package"]["ecosystem"] == "Ubuntu:24.04:LTS"
    (row,) = _apt(rep)
    assert row.why == (
        "vulnerability USN-9999-1 fixed in 3.0.13-0ubuntu3.2, not offered by this host's apt sources"
    )


def test_osv_failure_dnr_rows_still_planned(mk):
    """0064 r5: OSV failed: ONE did_not_run row (host, "apt", ""); the update rows are still
    planned and applied, the outcome still written, with no `unoffered` (held back)."""
    env = mk()
    ac = AptCve()
    ac.osv.fail = "timed out"
    rep = _run(env, FakeApt([_auto("libssl3t64")]), ac)
    dnr = [r for r in _apt(rep) if r.status == "did_not_run"]
    assert [(r.name, r.why) for r in dnr] == [
        ("", "vulnerability lookup failed: OSV /v1/querybatch: timed out (decision 0004)")
    ]
    up = next(r for r in _apt(rep) if r.name == "libssl3t64")
    assert up.status == "apply_now" and up.why.endswith(" passed")
    p = _outcome(env)
    assert "unoffered" not in p and "unfixed" not in p
    assert [x["name"] for x in p["pending"]] == []  # applied
    assert rep.outcome == "did_not_run"


@pytest.mark.parametrize("what", ["os", "sources"])
def test_unreadable_host_is_did_not_run(mk, what):
    """0021: the OS release or the source listing could not be read: did_not_run with the
    tree-could-not-be-read why, nothing sent to OSV."""
    env = mk()
    ac = AptCve()
    if what == "os":
        ac.os_fail = "os-release: rc 1"
    else:
        ac.src_fail = AptProbeFailed("dpkg-query (source packages): rc 2")
    rep = _run(env, FakeApt([]), ac)
    (row,) = _apt(rep)
    assert row.status == "did_not_run" and row.name == ""
    assert row.why.startswith("vulnerability check could not read the tree: ")
    assert ac.osv.posts == []
    assert "unoffered" not in _outcome(env)


def test_unsupported_os_skipped_with_why(mk):
    """An OS release OSV has no Debian/Ubuntu data for: no check, one row saying why (not
    did_not_run), nothing sent."""
    env = mk()
    ac = AptCve(os_name="debian-11")
    rep = _run(env, FakeApt([]), ac)
    (row,) = _apt(rep)
    assert row.status == "refused" and row.name == ""
    assert row.why == "vulnerability check not done: OSV has no Debian or Ubuntu data for debian-11"
    assert ac.osv.posts == [] and ac.reads == ["os"]
    assert exit_code(rep) == 0
    assert "unoffered" not in _outcome(env)


def test_cve_disabled_sends_nothing(mk):
    """0064 r2: `global.cve.enabled: false`: nothing read, nothing sent, no row mentions it."""
    env = mk(cve={"enabled": False})
    ac = AptCve()
    ac.vuln("openssl", "3.5.1-1", dsa())
    rep = _run(env, FakeApt([_auto("libssl3t64")]), ac)
    assert ac.osv.posts == [] and ac.osv.gets == [] and ac.reads == []
    (row,) = _apt(rep)
    assert row.vulns == () and "fixes" not in row.why
    assert "unoffered" not in _outcome(env)


def test_cadence_wait_checks_nothing(mk):
    """No completed apt plan (the 3 h cadence): no check, no OSV request."""
    env = mk()
    ac = AptCve()
    _run(env, FakeApt([]), ac)
    ac.osv.posts.clear()
    ac.reads.clear()
    _run(env, FakeApt([]), ac)
    assert ac.osv.posts == [] and ac.reads == []


def test_apt_constant_matches():
    assert _run_apt_cve.APT == _run_apt.APT


def _cfg(env):
    return load_live(env.cfg)[1]


# ---- fix round 1: rulings R22 (kernel ABI), R23 (kept back / phased), R24, R25 ----

UBUNTU_KERNELS = (
    "linux-image-6.8.0-45-generic\tlinux-signed\t6.8.0-45.45\t6.8.0-45.45\tii \n"
    "linux-modules-6.8.0-45-generic\tlinux\t6.8.0-45.45\t6.8.0-45.45\tii \n"
    "linux-image-6.8.0-50-generic\tlinux-signed\t6.8.0-50.51\t6.8.0-50.51\tii \n"
    "linux-modules-6.8.0-50-generic\tlinux\t6.8.0-50.51\t6.8.0-50.51\tii \n"
    "linux-generic\tlinux-meta\t6.8.0-50.51\t6.8.0-50.51\tii \n"
)
DEBIAN_KERNELS = (
    "linux-headers-6.1.0-25-common\tlinux\t6.1.106-3\t6.1.106-3\tii \n"
    "linux-image-amd64\tlinux-signed-amd64\t6.1.106+3\t6.1.106+3\tii \n"
)


def _listed(text):
    """The REAL source reader over a scripted dpkg-query listing."""
    runner = FakeRunner([(ENV + ["dpkg-query", "-W", "-f", QUERY_FORMAT], None,
                          Result(0, text.encode(), b""))])  # fmt: skip
    return installed_sources(runner)


def test_ubuntu_old_kernel_abi_is_never_unoffered(mk):
    """R22: the old ABI's linux-image/linux-modules stay installed beside a newer kernel and
    are never upgraded in place: not queried, so no unoffered; the meta package is checked."""
    env = mk()
    ac = AptCve(_listed(UBUNTU_KERNELS), "ubuntu-24.04")
    ac.vuln("linux", "6.8.0-45.45", usn(fixed="6.8.0-50.51", name="linux"))
    ac.vuln("linux-signed", "6.8.0-45.45", usn(fixed="6.8.0-50.51", name="linux-signed",
                                                vid="USN-9999-2"))  # fmt: skip
    rep = _run(env, FakeApt([]), ac)
    ((_, body),) = ac.osv.posts
    assert [q["package"]["name"] for q in body["queries"]] == ["linux-meta"]
    assert _apt(rep) == [] and _outcome(env)["unoffered"] == []


def test_debian_headers_common_is_never_unoffered_meta_still_checked(mk):
    env = mk()
    ac = AptCve(_listed(DEBIAN_KERNELS))
    ac.vuln("linux", "6.1.106-3", dsa(fixed="6.1.112-1", name="linux"))
    ac.vuln("linux-signed-amd64", "6.1.106+3", dsa(fixed="6.1.112+1", name="linux-signed-amd64",
                                                   vid="DSA-9999-3"))  # fmt: skip
    rep = _run(env, FakeApt([]), ac)
    ((_, body),) = ac.osv.posts
    assert [q["package"]["name"] for q in body["queries"]] == ["linux-signed-amd64"]
    assert [(r.name, r.status) for r in _apt(rep)] == [("linux-signed-amd64", "needs_you")]
    assert [x["source"] for x in _outcome(env)["unoffered"]] == ["linux-signed-amd64"]


def _kept(status, new=FIXED):
    return AptRow(_up("libssl3t64", new=new), status, "held back by apt", security="security")


@pytest.mark.parametrize(("status", "row_status"), [("held_back", "needs_you"),
                                                    ("deferred", "wait")])  # fmt: skip
def test_kept_back_or_phased_candidate_reaching_the_fix_is_pending(mk, status, row_status):
    """R23: a kept-back (or phased) package carries apt's candidate as target; a candidate at
    or above the fix makes it pending: annotated, not unoffered."""
    env = mk()
    ac = AptCve()
    ac.vuln("openssl", "3.5.1-1", dsa())
    rep = _run(env, FakeApt([_kept(status)]), ac)
    (row,) = _apt(rep)
    assert (row.name, row.status, row.target) == ("libssl3t64", row_status, FIXED)
    assert row.why.endswith(" (fixes DSA-9999-1)") and row.vulns == ("DSA-9999-1",)
    assert _outcome(env)["unoffered"] == []


def test_held_package_with_no_candidate_reaching_the_fix_is_unoffered(mk):
    """R23: apt-mark held, candidate below the fix: unoffered (design §6: held)."""
    env = mk()
    ac = AptCve()
    ac.vuln("openssl", "3.5.1-1", dsa())
    rep = _run(env, FakeApt([_kept("held_back", new="3.5.1-1+deb13u0")]), ac)
    assert [(r.name, r.status) for r in _apt(rep)] == [("libssl3t64", "needs_you"),
                                                       ("openssl", "needs_you")]  # fmt: skip
    assert next(r for r in _apt(rep) if r.name == "openssl").why == UNOFFERED


def test_unoffered_why_caps_ids_at_five(mk):
    """R25: at most 5 ids in the why, then ` and <n> more`; the row and the outcome keep all."""
    env = mk()
    ac = AptCve()
    for i in range(7):
        ac.vuln("openssl", "3.5.1-1", dsa(vid=f"DSA-999{i}-1"))
    rep = _run(env, FakeApt([]), ac)
    (row,) = _apt(rep)
    shown = ", ".join(f"DSA-999{i}-1" for i in range(5))
    assert row.why == f"vulnerability {shown} and 2 more fixed in {FIXED}, not offered by this host's apt sources"  # fmt: skip
    assert len(row.vulns) == 7 and len(_outcome(env)["unoffered"][0]["ids"]) == 7


class AptOnlyFailOsv(FakeOsv):
    """OSV that fails only the apt (Debian) queries."""

    def post_json(self, url, body, timeout):
        if body["queries"][0]["package"]["ecosystem"].startswith("Debian"):
            self.posts.append((url, body))
            raise FetchError(url, "timed out")
        return super().post_json(url, body, timeout)


def test_apt_lookup_failure_does_not_poison_pip(tmp_path):
    """R24: the apt check has its own OSV client: web1's apt lookup fails, web2's pip tree
    (later in the same pass) is still checked."""
    doc = _doc([_host("web1", "192.0.2.10", []), _host("web2", "192.0.2.11", [TREE])])
    env = CveEnv(tmp_path, doc)
    env.osv = AptOnlyFailOsv()
    env.lane.all[("web2", TREE)] = [Installed("examplelib", "2.3.0", "", True)]
    env.lane.inv[("web2", TREE)] = {"examplelib": "2.3.0"}
    env.fetcher.bodies["examplelib"] = _body({"2.3.0": OLD, "2.3.1": OLD})
    env.vuln("examplelib", "2.3.0", _fixed(GHSA, "examplelib", "2.3.1", CVE))
    base = env.ctx().apt
    apt = replace(base, sources=lambda r: OPENSSL if r.host == "web1" else {})
    rep = env.run(apt=apt)
    dnr = [
        r for r in rep.rows if r.host == "web1" and r.tree == "apt" and r.status == "did_not_run"
    ]
    assert [r.why for r in dnr] == [
        "vulnerability lookup failed: OSV /v1/querybatch: timed out (decision 0004)"
    ]
    (pip,) = [r for r in rep.rows if r.host == "web2" and r.tree == TREE]
    assert pip.vulns == (GHSA_LABEL,) and f"; fixes {GHSA_LABEL}" in pip.why
