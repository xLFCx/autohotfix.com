# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The per-host apt plan (FakeRunner-scripted; no network)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from autohotfix.apt.preview import apt_plan
from autohotfix.apt.probe import ARCHIVES, ENV, SAVE_DIR, AptBusy, AptProbeFailed
from autohotfix.config.model import Apt
from autohotfix.target.runner import FakeRunner, Result

SIM_ARGV = ["apt-get", "--simulate", "-q", "-o", "APT::Get::Show-Versions=1", "upgrade"]
ORIGIN = "Debian-Security:12/stable-security"


def res(rc=0, out=""):
    return Result(rc, out.encode(), b"")


def step(argv, result):
    return (ENV + argv, None, result)


def inst(name, old="1.0-1", new="1.0-2"):
    return f"Inst {name} [{old}] ({new} {ORIGIN} [amd64])\n"


def host(exclude=()):
    return SimpleNamespace(apt=Apt(True, tuple(exclude), ()))


def head(sim):
    return [
        step(["apt-get", "update", "-q"], res(0, "Hit:1 x\n")),
        step(["test", "-d", "/etc/pve"], res(1)),
        step(SIM_ARGV, res(0, sim)),
    ]


SEC = "http://deb.example.org/debian-security trixie-security/main amd64 Packages"
VENDOR = "https://pkg.example.com/repo any/main amd64 Packages"
NOREL = "https://nolabel.example.com/repo stable/main amd64 Packages"
FILES = (
    "Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n"
    f" 500 {SEC}\n     release v=13,o=Debian,a=stable-security,l=Debian-Security,c=main\n"
    f" 500 {VENDOR}\n     release o=examplevendor,n=any,c=main,b=amd64\n"
    f" 500 {NOREL}\n     release a=stable,c=main\n"
)


def policy(*names, src=None, new="1.0-2"):
    """The two `apt-cache policy` calls; every name offered from SEC unless ``src`` says."""
    src = src or {}
    blocks = "".join(
        f"{n}:\n  Installed: 1.0-1\n  Candidate: {new}\n  Version table:\n     {new} 500\n"
        f"        500 {src.get(n, SEC)}\n *** 1.0-1 100\n        100 /var/lib/dpkg/status\n"
        for n in names
    )
    return [
        step(["apt-cache", "policy"], res(0, FILES)),
        step(["apt-cache", "policy", "--", *names], res(0, blocks)),
    ]


CLOSURE = [
    "apt-get", "--simulate", "-q", "-o", "APT::Get::Show-Versions=1",
    "install", "--only-upgrade", "--no-remove", "--no-install-recommends", "--",
]  # fmt: skip


def closure(names, changes=None, rc=0):
    """One exact-change simulate of ``names`` (all 1.0-2); ``changes`` = what apt would do."""
    out = "".join(inst(n) for n in (changes if changes is not None else names))
    return step(CLOSURE + [f"{n}=1.0-2" for n in names], res(rc, out))


def deb(name, old="1.0-1"):
    return f"{ARCHIVES}/{name}_{old}_amd64.deb"


def have(name, ok=True):
    return step(["test", "-f", deb(name)], res(0 if ok else 1))


def no_copy(name, old="1.0-1"):
    fname = f"{name}_{old}_amd64.deb"
    return [
        step(["test", "-f", f"{ARCHIVES}/{fname}"], res(1)),
        step(["test", "-f", f"{SAVE_DIR}/{fname}"], res(1)),
        step(["install", "-d", "-m", "0700", "--", SAVE_DIR], res(0)),
        step(
            ["env", "-C", SAVE_DIR, "apt-get", "download", "-q", "--", f"{name}:amd64={old}"],
            res(100),
        ),
    ]


def dpkg_l(name, unit=False):
    out = "/usr/bin/x\n" + (f"/lib/systemd/system/{name}.service\n" if unit else "")
    return step(["dpkg", "-L", "--", name], res(0, out))


def test_mixed_plan():
    sim = (
        inst("curl")
        + inst("examplesvc")
        + inst("libc6")
        + inst("linux-image-6.1.0-28-amd64")
        + inst("exampleorphan")
        + inst("examplebanned")
        + "The following packages have been kept back:\n  examplekept\n"
        + "The following upgrades have been deferred due to phasing:\n  examplephased\n"
    )
    names = ["curl", "examplesvc", "libc6", "linux-image-6.1.0-28-amd64", "exampleorphan",
             "examplebanned"]  # fmt: skip
    r = FakeRunner(
        head(sim)
        + policy(*names, "examplekept", "examplephased")
        + [dpkg_l("curl"), dpkg_l("examplesvc", True), dpkg_l("libc6"), dpkg_l("exampleorphan")]
        + [have("curl"), have("examplesvc"), have("libc6")]
        + no_copy("exampleorphan")
        + [closure(["curl"]), closure(["examplesvc"]), closure(["libc6"])]
        + [closure(["exampleorphan"])]
    )
    plan = apt_plan(r, host(exclude=["examplebanned"]))
    r.assert_done()
    got = {row.up.name: row for row in plan.rows}
    assert {k: v.status for k, v in got.items()} == {
        "curl": "auto",
        "examplesvc": "risky",
        "libc6": "risky",
        "linux-image-6.1.0-28-amd64": "reboot_work",
        "exampleorphan": "risky",
        "examplebanned": "excluded",
        "examplekept": "held_back",
        "examplephased": "deferred",
    }
    assert got["curl"].rollback_deb == deb("curl")
    assert got["examplesvc"].rollback_deb == deb("examplesvc")
    assert "service" in got["examplesvc"].why
    assert got["examplesvc"].units == ("examplesvc.service",)  # I1: verified after the change
    assert got["curl"].units == ()
    assert got["exampleorphan"].why == "no rollback copy of exampleorphan 1.0-1"
    assert got["exampleorphan"].rollback_deb is None
    assert plan.refreshed.ok and plan.pve_node is False


def test_remove_makes_everything_new_and_probes_nothing_more():
    sim = inst("curl") + "Remv examplegone [1.0-1]\n"
    r = FakeRunner(head(sim) + policy("curl"))
    plan = apt_plan(r, host())
    r.assert_done()
    assert [row.status for row in plan.rows] == ["new", "new"]
    assert plan.rows[0].why == "upgrade would install/remove packages: examplegone"


def test_refresh_busy_propagates():
    err = Result(100, b"", b"E: Could not get lock /var/lib/apt/lists/lock")
    r = FakeRunner([step(["apt-get", "update", "-q"], err)])
    with pytest.raises(AptBusy):
        apt_plan(r, host())


def test_origins_off_matches_the_origin_of_a_repo_with_no_label():
    """I2: `origins_off` matches apt's Origin (o=) as well as its Label (l=); a candidate
    whose policy block names neither is origin_unknown, never auto."""
    sim = inst("exampletool") + inst("examplebare") + inst("curl")
    r = FakeRunner(
        head(sim)
        + policy("exampletool", "examplebare", "curl", src={"exampletool": VENDOR,
                                                           "examplebare": NOREL})
        + [dpkg_l("curl"), have("curl"), closure(["curl"])]
    )  # fmt: skip
    h = SimpleNamespace(apt=Apt(True, (), ("examplevendor",)))
    plan = apt_plan(r, h)
    r.assert_done()
    got = {row.up.name: row for row in plan.rows}
    assert got["exampletool"].status == "origin_off"
    assert got["exampletool"].why == "origin examplevendor switched off"
    assert got["examplebare"].status == "origin_unknown"
    assert "origin unknown" in got["examplebare"].why
    assert got["curl"].status == "auto"


def _plan(sim, names, probes, closures):
    r = FakeRunner(head(sim) + policy(*names) + probes + closures)
    plan = apt_plan(r, host())
    r.assert_done()
    return {row.up.qualified: row for row in plan.rows}


def test_auto_row_pulling_a_risky_dependency_leaves_the_batch():
    """C1 (decisions 0029, 0036): libc6-dev pulls libc6 in; the pair is ONE risky window
    change, never an any-hour batch member."""
    names = ["libc6-dev", "libc6"]
    got = _plan(
        inst("libc6-dev") + inst("libc6"),
        names,
        [dpkg_l("libc6-dev"), dpkg_l("libc6"), have("libc6-dev"), have("libc6")],
        [
            # the batch pulls libc6; the per-row simulate of the same spec list is reused
            closure(["libc6-dev"], ["libc6-dev", "libc6"]),
            closure(["libc6"]),
        ],
    )
    assert got["libc6-dev"].status == "risky" and got["libc6"].status == "risky"
    assert got["libc6-dev"].group == got["libc6"].group == ("libc6", "libc6-dev")
    assert "apt upgrades it with libc6 (risky)" in got["libc6-dev"].why


def test_lockstep_risky_pair_is_one_window_change():
    """C1: nginx and nginx-common upgrade together: one change, both rows in its group."""
    names = ["nginx", "nginx-common"]
    got = _plan(
        inst("nginx") + inst("nginx-common"),
        names,
        [dpkg_l("nginx"), dpkg_l("nginx-common"), have("nginx"), have("nginx-common")],
        [closure(["nginx"], names), closure(["nginx-common"], names)],
    )
    assert {r.status for r in got.values()} == {"risky"}
    assert got["nginx"].group == got["nginx-common"].group == ("nginx", "nginx-common")


def test_auto_row_pulling_a_non_candidate_is_needs_you_naming_it():
    """C1 (decision 0035): a set that pulls in reboot work, or a package outside the upgrade
    list, is a person's call; the why names what apt would also change."""
    sim = inst("examplepkg") + inst("linux-image-6.1.0-28-amd64") + inst("exampleother")
    names = ["examplepkg", "linux-image-6.1.0-28-amd64", "exampleother"]
    got = _plan(
        sim,
        names,
        [dpkg_l("examplepkg"), dpkg_l("exampleother"), have("examplepkg"), have("exampleother")],
        [
            closure(["examplepkg", "exampleother"],
                    ["examplepkg", "exampleother", "linux-image-6.1.0-28-amd64", "examplex"]),
            closure(["examplepkg"], ["examplepkg", "linux-image-6.1.0-28-amd64"]),
            closure(["exampleother"], ["exampleother", "examplex"]),
        ],
    )  # fmt: skip
    assert got["examplepkg"].status == "pulls_in"
    assert got["examplepkg"].why == (
        "upgrading examplepkg also upgrades linux-image-6.1.0-28-amd64 (reboot_work)"
    )
    assert got["exampleother"].status == "pulls_in"
    assert (
        "exampleother also upgrades examplex (not in the upgrade list)" in got["exampleother"].why
    )
    assert got["linux-image-6.1.0-28-amd64"].status == "reboot_work"


def test_clean_batch_needs_no_per_row_simulate():
    """C1: when the batch changes exactly itself, the auto rows stay in the batch."""
    names = ["curl", "examplepkg"]
    got = _plan(
        inst("curl") + inst("examplepkg"),
        names,
        [dpkg_l("curl"), dpkg_l("examplepkg"), have("curl"), have("examplepkg")],
        [closure(names)],
    )
    assert {r.status for r in got.values()} == {"auto"}
    assert all(r.group == () for r in got.values())


def test_closure_simulate_that_fails_is_a_probe_failure():
    """C1 (decision 0021): a closure that cannot be read is did_not_run for apt."""
    r = FakeRunner(
        head(inst("curl")) + policy("curl") + [dpkg_l("curl"), have("curl")]
        + [closure(["curl"], rc=100)]
    )  # fmt: skip
    with pytest.raises(AptProbeFailed, match="simulate install"):
        apt_plan(r, host())


def test_r2_batch_inconsistent_after_regrouping_is_needs_you_for_the_row_that_needs_it():
    """R2 (decisions 0029, 0036): the whole batch is clean, but examplesvc (risky) pulls
    examplelib into its window change. The batch left behind ({curl, examplepkg}) is
    simulated again: curl needs examplelib, so curl is a person's call naming examplelib;
    examplepkg stays in the (re-simulated, now consistent) batch."""
    names = ["curl", "examplelib", "examplepkg", "examplesvc"]
    got = _plan(
        inst("curl") + inst("examplelib") + inst("examplepkg") + inst("examplesvc"),
        names,
        [dpkg_l("curl"), dpkg_l("examplelib"), dpkg_l("examplepkg"),
         dpkg_l("examplesvc", unit=True)]
        + [have(n) for n in names],
        [
            closure(["curl", "examplelib", "examplepkg"]),  # the first batch: consistent
            closure(["examplesvc"], ["examplesvc", "examplelib"]),  # risky pulls examplelib
            closure(["curl", "examplepkg"], ["curl", "examplelib", "examplepkg"]),  # final
            closure(["curl"], ["curl", "examplelib"]),  # who needs examplelib
            closure(["examplepkg"]),  # also the reduced batch: one simulate, reused
        ],
    )  # fmt: skip
    assert got["examplelib"].status == got["examplesvc"].status == "risky"
    assert got["curl"].status == "pulls_in"
    assert got["curl"].why == (
        "upgrading curl also changes examplelib, which is not in the any-hour batch"
    )
    assert got["examplepkg"].status == "auto"


def test_r2_batch_whose_only_row_needs_a_risky_member_empties():
    """R2: the reduced batch is empty: no further simulate, nothing left in the batch."""
    names = ["curl", "examplelib", "examplesvc"]
    got = _plan(
        inst("curl") + inst("examplelib") + inst("examplesvc"),
        names,
        [dpkg_l("curl"), dpkg_l("examplelib"), dpkg_l("examplesvc", unit=True)]
        + [have(n) for n in names],
        [
            closure(["curl", "examplelib"]),
            closure(["examplesvc"], ["examplesvc", "examplelib"]),
            closure(["curl"], ["curl", "examplelib"]),  # final batch == curl's own closure
        ],
    )
    assert got["curl"].status == "pulls_in" and "examplelib" in got["curl"].why
    assert not [r for r in got.values() if r.status == "auto"]


def test_r2_final_batch_simulate_that_fails_is_a_probe_failure():
    """R2 (decision 0021): the re-simulate that cannot run is did_not_run for apt."""
    names = ["curl", "examplelib", "examplesvc"]
    r = FakeRunner(
        head(inst("curl") + inst("examplelib") + inst("examplesvc")) + policy(*names)
        + [dpkg_l("curl"), dpkg_l("examplelib"), dpkg_l("examplesvc", unit=True)]
        + [have(n) for n in names]
        + [closure(["curl", "examplelib"]),
           closure(["examplesvc"], ["examplesvc", "examplelib"]),
           closure(["curl"], rc=100)]
    )  # fmt: skip
    with pytest.raises(AptProbeFailed, match="simulate install"):
        apt_plan(r, host())


def test_r2_a_gap_no_single_row_explains_takes_every_row_out_of_the_batch():
    """R2 (decision 0021): the final batch leaves examplepkg not upgraded, and neither row's
    own closure explains it: no row of a batch the apply would refuse stays automatic."""
    names = ["curl", "examplelib", "examplepkg", "examplesvc"]
    got = _plan(
        inst("curl") + inst("examplelib") + inst("examplepkg") + inst("examplesvc"),
        names,
        [dpkg_l("curl"), dpkg_l("examplelib"), dpkg_l("examplepkg"),
         dpkg_l("examplesvc", unit=True)]
        + [have(n) for n in names],
        [
            closure(["curl", "examplelib", "examplepkg"]),
            closure(["examplesvc"], ["examplesvc", "examplelib"]),
            closure(["curl", "examplepkg"], ["curl"]),
            closure(["curl"]),
            closure(["examplepkg"]),
        ],
    )  # fmt: skip
    for n in ("curl", "examplepkg"):
        assert got[n].status == "pulls_in"
        assert got[n].why == "the any-hour batch as a whole also changes: examplepkg not upgraded"


UPD = "http://deb.example.org/debian trixie-updates/main amd64 Packages"
FILES_UPD = FILES + f" 500 {UPD}\n     release o=Debian,a=stable-updates,n=trixie-updates,c=main\n"


BARE = "https://bare.example.com/repo x/main amd64 Packages"
FILES_BARE = FILES_UPD + f" 500 {BARE}\n     release o=examplevendor,c=main\n"


def _policy_held(blocks, files=FILES_BARE):
    return [
        step(["apt-cache", "policy"], res(0, files)),
        step(["apt-cache", "policy", "--", "examplekept"], res(0, blocks)),
    ]


def _block(name, cand, src):
    return (
        f"{name}:\n  Installed: 1.0-1\n  Candidate: {cand}\n  Version table:\n"
        f"     {cand} 500\n        500 {src}\n *** 1.0-1 100\n        100 /var/lib/dpkg/status\n"
    )


KEPT = "The following packages have been kept back:\n  examplekept\n"
PHASED = "The following upgrades have been deferred due to phasing:\n  examplekept\n"


@pytest.mark.parametrize(
    ("tail", "src", "want"),
    [
        (KEPT, UPD, "regular"),
        (KEPT, SEC, "security"),
        (PHASED, UPD, "regular"),
    ],
)
def test_held_back_and_deferred_rows_are_labelled_from_their_candidate(tail, src, want):
    r = FakeRunner(head(tail) + _policy_held(_block("examplekept", "1.0-2", src)))
    plan = apt_plan(r, host())
    r.assert_done()
    assert [row.security for row in plan.rows] == [want]


KEPT_V = "The following packages have been kept back:\n   examplekept (1.0-1 => 1.0-2)\n"
PHASED_V = (
    "The following upgrades have been deferred due to phasing:\n   examplekept (1.0-1 => 1.0-2)\n"
)


@pytest.mark.parametrize(("tail", "status"), [(KEPT_V, "held_back"), (PHASED_V, "deferred")])
def test_kept_and_phased_rows_carry_the_printed_candidate(tail, status):
    """Ruling R23: the row's old/new are apt's printed (installed, candidate), and its label
    is read for that same version (one source of truth with the policy read)."""
    r = FakeRunner(head(tail) + _policy_held(_block("examplekept", "1.0-2", SEC)))
    plan = apt_plan(r, host())
    r.assert_done()
    (row,) = plan.rows
    assert (row.status, row.up.old, row.up.new, row.security) == (status, "1.0-1", "1.0-2",
                                                                  "security")  # fmt: skip


@pytest.mark.parametrize(
    "blocks",
    [
        "examplekept:\n  Installed: 1.0-1\n  Candidate: (none)\n  Version table:\n",
        "",
        _block("examplekept", "1.0-2", BARE),
    ],
)
def test_held_back_with_no_or_unreadable_candidate_stays_unknown(blocks):
    r = FakeRunner(head(KEPT) + _policy_held(blocks))
    plan = apt_plan(r, host())
    assert [row.security for row in plan.rows] == ["unknown"]


def test_new_path_rows_are_labelled():
    sim = inst("curl") + "Inst examplenew (1.0-2 Debian:12/stable [amd64])\n"
    r = FakeRunner(head(sim) + policy("curl", "examplenew"))
    plan = apt_plan(r, host())
    r.assert_done()
    assert {row.up.name: row.security for row in plan.rows} == {
        "curl": "security",
        "examplenew": "security",
    }


def test_watch_plan_fetches_no_rollback_copies(monkeypatch):
    """I2 (decision 0080 r3): with fetch_copies=False the plan never looks for or downloads a
    rollback copy (no `test -f`, `install -d` or `apt-get download`): the index refresh is its
    only write. Labels and the auto/risky split are unchanged; an auto row has no copy."""
    from autohotfix.apt import preview

    def boom(*a, **k):
        raise AssertionError("rollback_copy called in watch mode")

    monkeypatch.setattr(preview, "rollback_copy", boom)
    r = FakeRunner(
        head(inst("curl") + inst("examplesvc"))
        + policy("curl", "examplesvc")
        + [dpkg_l("curl"), dpkg_l("examplesvc", True)]
        + [closure(["curl"]), closure(["examplesvc"])]
    )
    plan = apt_plan(r, host(), fetch_copies=False)
    r.assert_done()
    got = {x.up.name: (x.status, x.rollback_deb, x.security) for x in plan.rows}
    assert got == {"curl": ("auto", None, "security"), "examplesvc": ("risky", None, "security")}


def test_install_plan_still_fetches_rollback_copies(monkeypatch):
    """I2: the default (install mode) still asks for every auto row's rollback copy."""
    from autohotfix.apt import preview

    asked = []

    def spy(runner, name, old, arch):
        asked.append(name)
        return deb(name)

    monkeypatch.setattr(preview, "rollback_copy", spy)
    r = FakeRunner(head(inst("curl")) + policy("curl") + [dpkg_l("curl")] + [closure(["curl"])])
    plan = apt_plan(r, host())
    r.assert_done()
    assert asked == ["curl"] and plan.rows[0].rollback_deb == deb("curl")
