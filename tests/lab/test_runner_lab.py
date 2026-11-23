# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Real-ssh checks of SshRunner. Runs only when the AHF_LAB_* variables are set."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from autohotfix.config.model import Apt, Host, Windows
from autohotfix.target.runner import SshRunner, TargetUnreachable

_VARS = ("AHF_LAB_HOST", "AHF_LAB_KEY", "AHF_LAB_KNOWN_HOSTS", "AHF_LAB_OWNER")
pytestmark = pytest.mark.skipif(
    not all(os.environ.get(v) for v in _VARS), reason="AHF_LAB_* not set"
)


@pytest.fixture
def lab():
    host = Host(
        id="lab", addr=os.environ["AHF_LAB_HOST"], ssh_user="root", sudo=False, os="debian",
        approved=True, paused_until=None, windows=Windows((), (), "UTC"), reboot="ask",
        reboot_group=None, hypervisor=None, apt=Apt(True, (), ()), trees=(), units=(),
        web=(), low_risk_during_watch=False,
    )  # fmt: skip
    r = SshRunner(host, Path(os.environ["AHF_LAB_KEY"]), Path(os.environ["AHF_LAB_KNOWN_HOSTS"]))
    return r, os.environ["AHF_LAB_OWNER"]


def test_trap_term_sleep_times_out_and_dies(lab):
    r, _ = lab
    t0 = time.monotonic()
    res = r.run(["sh", "-c", "trap '' TERM; exec sleep 31337"], timeout=2)
    assert res.timed_out and res.rc == -1
    assert time.monotonic() - t0 < 20
    time.sleep(1)
    left = r.run(["pgrep", "-f", "[s]leep 31337"])
    assert left.rc == 1 and left.stdout == b""


def test_home_after_switch(lab):
    r, owner = lab
    res = r.run(["sh", "-c", 'echo "$HOME"'], as_user=owner, home="/tmp")
    assert res.rc == 0 and res.stdout.strip() == b"/tmp"


def test_clean_env(lab, monkeypatch):
    r, _ = lab
    monkeypatch.setenv("AHF_SECRET_PROBE", "leak")
    res = r.run(["env"])
    assert b"AHF_SECRET_PROBE" not in res.stdout
    assert b"PATH=" in res.stdout


def test_cat_returns_promptly(lab):
    r, _ = lab
    t0 = time.monotonic()
    res = r.run(["cat"], timeout=30)
    assert res.rc == 0 and time.monotonic() - t0 < 15


@pytest.mark.parametrize("timeout", [1, 0.01])
def test_auth_failure_is_unreachable(timeout):
    # 0.01 s makes the run finish after the timeout, so only the anchored
    # "<user>@<addr>: Permission denied (" marker keeps it TargetUnreachable.
    addr = os.environ["AHF_LAB_HOST"]
    host = Host(
        id="lab", addr=addr, ssh_user="nosuchuser", sudo=False, os="debian",
        approved=True, paused_until=None, windows=Windows((), (), "UTC"), reboot="ask",
        reboot_group=None, hypervisor=None, apt=Apt(True, (), ()), trees=(), units=(),
        web=(), low_risk_during_watch=False,
    )  # fmt: skip
    r = SshRunner(host, Path(os.environ["AHF_LAB_KEY"]), Path(os.environ["AHF_LAB_KNOWN_HOSTS"]))
    with pytest.raises(TargetUnreachable) as ei:
        r.run(["true"], timeout=timeout)
    lines = ei.value.stderr.splitlines()
    assert any(ln.startswith(f"nosuchuser@{addr}: Permission denied (") for ln in lines)
