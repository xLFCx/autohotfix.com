# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The nightly OS patch job (decision 0078 r8, R11, R13, R16). No real apk, nginx or socket."""

from __future__ import annotations

import fcntl
import json
import os
import stat

import pytest

from autohotfix.appliance import layout, patch
from autohotfix.board import tls
from autohotfix.target._ssh_common import Result

FP = "SHA256:" + ":".join(["AB"] * 32)
SIM = (
    b"(1/3) Upgrading nginx (1.26.2-r0 -> 1.26.3-r0)\n"
    b"(2/3) Upgrading musl (1.2.5-r0 -> 1.2.5-r1)\n"
    b"(3/3) Installing libfoo (1.0-r0)\n"
)


class Clock:
    def __init__(self):
        self.t = 0.0
        self.slept: list[float] = []

    def monotonic(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


class Runner:
    def __init__(self, sim=SIM, fail=None):
        self.sim, self.fail, self.calls, self.timeouts = sim, fail or {}, [], {}

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        key = " ".join(argv)
        self.calls.append(key)
        self.timeouts[key] = timeout
        if key in self.fail:
            return Result(1, b"", self.fail[key])
        if key == "apk upgrade --simulate":
            return Result(0, self.sim, b"")
        return Result(0, b"", b"")


@pytest.fixture
def L(tmp_path, monkeypatch):
    L = layout.under(tmp_path)
    L.STATUS_DIR.mkdir(parents=True)
    L.ENGINE_LOCK.write_bytes(b"")
    monkeypatch.setattr(
        tls, "read_cert", lambda d: tls.CertInfo(FP, ("ahf.lan", "x.lan"), ("192.0.2.5",), "n")
    )
    monkeypatch.setattr(patch, "_boot_id", lambda: "boot-1")
    monkeypatch.setattr(patch, "RUN_LOCK_WAIT_S", 0.3)  # the readdress lock waits in real time
    return L


def good_fetch(host):
    return 200, FP


def status(L):
    return json.loads((L.STATUS_DIR / "patch.json").read_text())


def go(L, lr=None, fetch=good_fetch, clock=None):
    lr = lr or Runner()
    return patch.run(L, lr, clock or Clock(), fetch=fetch), lr


def test_nothing_to_upgrade(L):
    rc, lr = go(L, Runner(sim=b""))
    assert rc == 0
    assert lr.calls == ["apk update", "apk upgrade --simulate"]
    d = status(L)
    assert d["outcome"] == "passed" and d["reason"] == "nothing to upgrade"
    assert d["changed"] == [] and d["reboot_needed"] is False and d["at"]
    st = (L.STATUS_DIR / "patch.json").stat()
    assert stat.S_IMODE(st.st_mode) == 0o644
    assert sorted(p.name for p in L.STATUS_DIR.iterdir()) == ["engine.lock", "patch.json"]


def test_upgrade_restarts_and_verifies(L):
    seen = []
    rc, lr = go(L, fetch=lambda h: (seen.append(h), (200, FP))[1])
    assert rc == 0
    assert lr.calls == [
        "apk update",
        "apk upgrade --simulate",
        "apk upgrade",
        "nginx -t",
        "rc-service nginx restart",
        "rc-service autohotfix-board restart",
    ]
    assert lr.timeouts["apk upgrade"] >= 1800
    assert seen == ["ahf.lan"]
    d = status(L)
    assert d["outcome"] == "passed" and d["changed"] == ["nginx", "musl", "libfoo"]
    assert d["reboot_needed"] is False


def test_apk_upgrade_failure(L):
    rc, lr = go(L, Runner(fail={"apk upgrade": b"ERROR: x\nERROR: disk full\n"}))
    assert rc == 1
    assert "nginx -t" not in lr.calls
    d = status(L)
    assert d["outcome"] == "failed" and "disk full" in d["reason"]


def test_simulate_failure_is_failed(L):
    rc, lr = go(L, Runner(fail={"apk upgrade --simulate": b"ERROR: unable to select\n"}))
    assert rc == 1 and "unable to select" in status(L)["reason"]
    assert "apk upgrade" not in lr.calls


def test_apk_update_failure(L):
    rc, _ = go(L, Runner(fail={"apk update": b"fetch failed\n"}))
    assert rc == 1 and status(L)["outcome"] == "failed"


def test_nginx_t_fails_no_reload(L):
    lr = Runner(fail={"nginx -t": b'nginx: [emerg] unknown directive "x"\nnginx: test failed\n'})
    rc, lr = go(L, lr)
    assert rc == 1
    assert "rc-service nginx restart" not in lr.calls
    assert not any("autohotfix-board" in c for c in lr.calls)
    d = status(L)
    assert d["outcome"] == "failed"
    assert d["reason"] == 'nginx -t: nginx: [emerg] unknown directive "x"'


def test_verify_fails_marks_failed(L):
    clock = Clock()
    rc, _ = go(L, fetch=lambda h: (200, "SHA256:other"), clock=clock)
    assert rc == 1
    d = status(L)
    assert d["outcome"] == "failed" and d["reason"].startswith("verify")
    assert 60 <= clock.t < 90 and clock.slept


def test_verify_retries_until_up(L):
    n = []

    def fetch(h):
        n.append(1)
        if len(n) < 3:
            raise OSError("refused")
        return 200, FP

    rc, _ = go(L, fetch=fetch)
    assert rc == 0 and len(n) == 3


def test_verify_non_200_fails(L):
    rc, _ = go(L, fetch=lambda h: (502, FP))
    assert rc == 1 and status(L)["outcome"] == "failed"


def test_kernel_change_sets_reboot_needed(L):
    sim = SIM + b"(4/4) Upgrading linux-virt (6.6.1-r0 -> 6.6.2-r0)\n"
    rc, _ = go(L, Runner(sim=sim))
    assert rc == 0
    assert status(L)["reboot_needed"] is True


def test_non_kernel_linux_packages_do_not_flag(L):
    sim = b"(1/1) Upgrading linux-pam (1.6.0-r0 -> 1.6.1-r0)\n"
    go(L, Runner(sim=sim))
    assert status(L)["reboot_needed"] is False


def test_reboot_needed_survives_a_quiet_night_until_reboot(L, monkeypatch):
    go(L, Runner(sim=b"(1/1) Upgrading linux-lts (1-r0 -> 2-r0)\n"))
    go(L, Runner(sim=b""))
    assert status(L)["reboot_needed"] is True
    monkeypatch.setattr(patch, "_boot_id", lambda: "boot-2")
    go(L, Runner(sim=b""))
    assert status(L)["reboot_needed"] is False


def test_waits_for_engine_lock_then_did_not_run(L):
    fd = os.open(L.ENGINE_LOCK, os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        clock = Clock()
        rc, lr = go(L, clock=clock)
    finally:
        os.close(fd)
    assert rc == 2 and lr.calls == []
    assert clock.t >= 1800
    d = status(L)
    assert d["outcome"] == "did_not_run" and d["reason"] == "engine pass running"


def test_engine_lock_missing_is_not_created(L):
    L.ENGINE_LOCK.unlink()
    rc, lr = go(L)
    assert rc == 2 and lr.calls == []
    assert not L.ENGINE_LOCK.exists()
    d = status(L)
    assert d["outcome"] == "did_not_run" and d["reason"] == "not set up yet"


def test_readdress_lock_busy_is_did_not_run_after_upgrade(L):
    L.RUN_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(L.RUN_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        rc, lr = go(L)
    finally:
        os.close(fd)
    assert rc == 2
    assert "nginx -t" not in lr.calls and "apk upgrade" in lr.calls
    d = status(L)
    assert d["outcome"] == "did_not_run" and d["reason"] == "address change running"
    assert d["changed"] == ["nginx", "musl", "libfoo"]


def test_nginx_steps_hold_run_lock(L):
    probe = {}

    class R(Runner):
        def run(self, argv, *a, **k):
            if argv == ["nginx", "-t"]:
                fd = os.open(L.RUN_LOCK, os.O_RDWR)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    probe["held"] = False
                except BlockingIOError:
                    probe["held"] = True
                finally:
                    os.close(fd)
            return super().run(argv, *a, **k)

    go(L, R())
    assert probe == {"held": True}


def test_failed_status_survives_a_did_not_run(L):
    go(L, Runner(fail={"apk upgrade": b"boom\n"}))
    L.ENGINE_LOCK.unlink()
    rc, _ = go(L)
    assert rc == 2 and status(L)["outcome"] == "failed"
    L.ENGINE_LOCK.write_bytes(b"")
    go(L, Runner(sim=b""))
    assert status(L)["outcome"] == "passed"


def test_cli_registers_patch():
    from autohotfix import cli

    a = cli._parser().parse_args(["appliance", "patch"])
    assert a.appliance_cmd == "patch"
