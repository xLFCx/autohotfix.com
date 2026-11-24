# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The per-host apt plan (FakeRunner-scripted; no network)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from autohotfix.apt.preview import apt_plan
from autohotfix.apt.probe import ARCHIVES, ENV, SAVE_DIR, AptBusy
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
    r = FakeRunner(
        head(sim)
        + [dpkg_l("curl"), dpkg_l("examplesvc", True), dpkg_l("libc6"), dpkg_l("exampleorphan")]
        + [have("curl"), have("examplesvc"), have("libc6")]
        + no_copy("exampleorphan")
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
    assert got["exampleorphan"].why == "no rollback copy of exampleorphan 1.0-1"
    assert got["exampleorphan"].rollback_deb is None
    assert plan.refreshed.ok and plan.pve_node is False


def test_remove_makes_everything_new_and_probes_nothing_more():
    sim = inst("curl") + "Remv examplegone [1.0-1]\n"
    r = FakeRunner(head(sim))
    plan = apt_plan(r, host())
    r.assert_done()
    assert [row.status for row in plan.rows] == ["new", "new"]
    assert plan.rows[0].why == "upgrade would install/remove packages: examplegone"


def test_refresh_busy_propagates():
    err = Result(100, b"", b"E: Could not get lock /var/lib/apt/lists/lock")
    r = FakeRunner([step(["apt-get", "update", "-q"], err)])
    with pytest.raises(AptBusy):
        apt_plan(r, host())
