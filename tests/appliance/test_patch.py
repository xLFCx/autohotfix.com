# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The nightly OS patch job (decision 0078 r8, R11, R13, R16). No real apk, nginx or socket.
patch.json is root's (r4 amended 2026-12-05, launch review r9 I1): the board cannot fake it."""

from __future__ import annotations

import fcntl
import json
import os
import socket
import ssl
import stat
import threading

import pytest

from autohotfix.appliance import layout, patch, rootio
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
    L.ROOT_STATUS.mkdir(parents=True)
    L.ENGINE_LOCK.write_bytes(b"")
    monkeypatch.setattr(
        tls,
        "read_cert",
        lambda d, **kw: tls.CertInfo(FP, ("ahf.lan", "x.lan"), ("192.0.2.5",), "n"),
    )
    monkeypatch.setattr(patch, "_boot_id", lambda: "boot-1")
    monkeypatch.setattr(patch, "RUN_LOCK_WAIT_S", 0.3)  # the readdress lock waits in real time
    return L


def good_fetch(host):
    return 200, FP


def status(L):
    return json.loads((L.ROOT_STATUS / "patch.json").read_text())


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
    st = (L.ROOT_STATUS / "patch.json").stat()
    assert stat.S_IMODE(st.st_mode) == 0o640  # root:autohotfix: the board reads, never writes
    assert sorted(p.name for p in L.ROOT_STATUS.iterdir()) == ["patch.json"]
    assert sorted(p.name for p in L.STATUS_DIR.iterdir()) == ["engine.lock"]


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


def test_nginx_t_reason_skips_syntax_ok(L):
    """nginx -t prints "syntax is ok" first even when it then fails (T15 boot)."""
    err = (
        b"nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n"
        b'nginx: [emerg] open() "/run/nginx/nginx.pid" failed (2: No such file or directory)\n'
        b"nginx: configuration file /etc/nginx/nginx.conf test failed\n"
    )
    rc, _ = go(L, Runner(fail={"nginx -t": err}))
    assert rc == 1
    assert status(L)["reason"] == (
        'nginx -t: nginx: [emerg] open() "/run/nginx/nginx.pid" failed (2: No such file or directory)'
    )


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


def test_did_not_run_keeps_failed_and_adds_last_attempt(L):
    go(
        L,
        Runner(sim=b"(1/1) Upgrading linux-lts (1-r0 -> 2-r0)\n", fail={"apk upgrade": b"boom\n"}),
    )
    first = status(L)
    L.ENGINE_LOCK.unlink()
    rc, _ = go(L)
    assert rc == 2
    d = status(L)
    assert d["outcome"] == "failed" and d["reason"] == first["reason"] and d["at"] == first["at"]
    assert d["reboot_needed"] is True
    la = d["last_attempt"]
    assert la["outcome"] == "did_not_run" and la["reason"] == "not set up yet" and la["at"]
    L.ENGINE_LOCK.write_bytes(b"")
    go(L, Runner(sim=b""))
    d = status(L)
    assert d["outcome"] == "passed" and "last_attempt" not in d


def test_pending_after_busy_readdress_lock_restarts_next_night(L):
    L.RUN_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(L.RUN_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        go(L)
    finally:
        os.close(fd)
    assert status(L)["pending"] is True
    rc, lr = go(L, Runner(sim=b""))
    assert rc == 0
    assert lr.calls == [
        "apk update",
        "apk upgrade --simulate",
        "nginx -t",
        "rc-service nginx restart",
        "rc-service autohotfix-board restart",
    ]
    d = status(L)
    assert d["outcome"] == "passed" and d["pending"] is False


def test_nginx_t_failure_is_not_forgotten_by_a_quiet_night(L):
    bad = Runner(fail={"nginx -t": b"nginx: [emerg] bad\n"})
    go(L, bad)
    assert status(L)["pending"] is True
    rc, lr = go(L, Runner(sim=b"", fail={"nginx -t": b"nginx: [emerg] bad\n"}))
    assert rc == 1 and status(L)["outcome"] == "failed" and "nginx -t" in lr.calls
    rc, _ = go(L, Runner(sim=b""))
    assert rc == 0 and status(L)["outcome"] == "passed"


def test_failed_verify_is_rechecked_next_night(L):
    go(L, fetch=lambda h: (502, FP))
    seen = []
    rc, lr = go(L, Runner(sim=b""), fetch=lambda h: (seen.append(h), (200, FP))[1])
    assert rc == 0 and seen and "rc-service autohotfix-board restart" in lr.calls
    assert status(L)["outcome"] == "passed"


def test_quiet_night_after_pass_does_nothing(L):
    go(L)
    seen = []
    _rc, lr = go(L, Runner(sim=b""), fetch=lambda h: (seen.append(h), (200, FP))[1])
    assert lr.calls == ["apk update", "apk upgrade --simulate"]  # verify only, no restarts
    assert seen == ["ahf.lan"]
    assert status(L)["outcome"] == "passed"


def test_quiet_night_verify_fails_then_chain_next_night(L):
    go(L)
    rc, lr = go(L, Runner(sim=b""), fetch=lambda h: (502, FP))
    assert rc == 1 and lr.calls == ["apk update", "apk upgrade --simulate"]
    d = status(L)
    assert d["outcome"] == "failed" and d["reason"].startswith("verify: status 502")
    rc, lr = go(L, Runner(sim=b""))
    assert rc == 0 and "rc-service autohotfix-board restart" in lr.calls
    assert status(L)["outcome"] == "passed"


def test_no_previous_file_nothing_to_upgrade_still_verifies(L):
    seen = []
    rc, _ = go(L, Runner(sim=b""), fetch=lambda h: (seen.append(h), (502, FP))[1])
    assert seen and rc == 1 and status(L)["outcome"] == "failed"


def test_crash_keeps_kernel_flag_and_changed(L):
    class R(Runner):
        def run(self, argv, *a, **k):
            if argv == ["nginx", "-t"]:
                raise RuntimeError("x")
            return super().run(argv, *a, **k)

    rc, _ = go(L, R(sim=SIM + b"(4/4) Upgrading linux-virt (1-r0 -> 2-r0)\n"))
    d = status(L)
    assert rc == 1 and d["reason"] == "internal error: RuntimeError"
    assert d["reboot_needed"] is True and "linux-virt" in d["changed"] and d["pending"] is True


@pytest.mark.parametrize("bad", ["x", 5, {"a": 1}])
def test_malformed_previous_changed_does_not_crash(L, bad):
    def put(doc):
        (L.ROOT_STATUS / "patch.json").write_text(json.dumps(doc))

    put({"outcome": "failed", "reason": "r", "at": "t", "changed": bad})  # engine-busy path
    L.ENGINE_LOCK.unlink()
    rc, _ = go(L)
    assert rc == 2 and status(L)["outcome"] == "failed" and status(L)["changed"] == []
    L.ENGINE_LOCK.write_bytes(b"")
    put({"outcome": "failed", "reason": "r", "at": "t", "pending": True, "changed": bad})
    rc, _ = go(L, Runner(sim=b""))  # pending path
    assert rc == 0 and status(L)["outcome"] == "passed"


def test_nginx_restart_failure_tries_start(L):
    rc, lr = go(
        L, Runner(fail={"rc-service nginx restart": b"busy\n", "rc-service nginx start": b"no\n"})
    )
    assert rc == 1
    assert "rc-service nginx start" in lr.calls
    assert not any("autohotfix-board" in c for c in lr.calls)
    d = status(L)
    assert d["outcome"] == "failed" and "nginx is stopped" in d["reason"]
    assert d["pending"] is True


def test_nginx_restart_failure_start_recovers(L):
    rc, lr = go(L, Runner(fail={"rc-service nginx restart": b"busy\n"}))
    assert rc == 0 and "rc-service autohotfix-board restart" in lr.calls


def test_board_restart_failure(L):
    rc, _lr = go(L, Runner(fail={"rc-service autohotfix-board restart": b"stuck\n"}))
    assert rc == 1
    d = status(L)
    assert d["outcome"] == "failed" and d["reason"] == "board restart: stuck"
    assert d["pending"] is True


def test_apk_failure_keeps_kernel_flag(L):
    sim = b"(1/1) Upgrading linux-virt (1-r0 -> 2-r0)\n"
    go(L, Runner(sim=sim, fail={"apk upgrade": b"boom\n"}))
    assert status(L)["reboot_needed"] is True


def test_timeout_reason(L):
    class R(Runner):
        def run(self, argv, *a, **k):
            if argv == ["apk", "update"]:
                return Result(124, b"", b"", timed_out=True)
            return super().run(argv, *a, **k)

    rc, _ = go(L, R())
    assert rc == 1 and status(L)["reason"].startswith("apk update: timed out after 300 s")


def test_missing_status_dir_is_not_created(L, capsys):
    import shutil

    shutil.rmtree(L.ROOT_STATUS)
    rc, lr = go(L)
    assert rc == 2 and lr.calls == [] and not L.ROOT_STATUS.exists()
    assert capsys.readouterr().err.strip() != ""


def test_internal_error_never_leaves_stale_passed(L):
    go(L, Runner(sim=b""))
    assert status(L)["outcome"] == "passed"

    class R(Runner):
        def run(self, argv, *a, **k):
            raise RuntimeError("secret detail")

    rc, _ = go(L, R())
    d = status(L)
    assert rc == 1 and d["outcome"] == "failed" and d["reason"] == "internal error: RuntimeError"


def test_cli_registers_patch():
    from autohotfix import cli

    a = cli._parser().parse_args(["appliance", "patch"])
    assert a.appliance_cmd == "patch"


# ------------------------------------- final review M1: the temp file cannot be redirected


def _put(L, doc):
    fd = patch._status_dir(L)
    try:
        patch._write(fd, doc)
    finally:
        os.close(fd)


def test_planted_symlink_at_a_temp_name_cannot_redirect_the_write(L, tmp_path, monkeypatch):
    """root's patch.json temp name is random and created O_CREAT|O_EXCL|O_NOFOLLOW, mode set
    through the descriptor: a symlink planted at any name is neither written through nor
    chmodded."""
    victim = tmp_path / "victim"
    victim.write_text("root file\n")
    os.chmod(victim, 0o600)
    planted = L.ROOT_STATUS / f".patch.json.tmp{os.getpid()}"
    os.symlink(victim, planted)
    chmods: list = []
    real_chmod = os.chmod
    monkeypatch.setattr(os, "chmod", lambda *a, **k: (chmods.append(a), real_chmod(*a, **k)))
    _put(L, {"outcome": "passed"})
    assert status(L) == {"outcome": "passed"}
    assert victim.read_text() == "root file\n" and (victim.stat().st_mode & 0o777) == 0o600
    assert chmods == []  # never a chmod by path
    assert planted.is_symlink()  # left alone
    assert (os.stat(L.ROOT_STATUS / "patch.json").st_mode & 0o777) == 0o640
    names = {p.name for p in L.ROOT_STATUS.iterdir() if "patch.json" in p.name}
    assert names == {"patch.json", planted.name}  # no temp left behind


def test_write_uses_a_random_temp_name(L, monkeypatch):
    seen: list = []
    real_open = os.open

    def spy(path, flags, *a, **k):
        seen.append((str(path), flags))
        return real_open(path, flags, *a, **k)

    monkeypatch.setattr(os, "open", spy)
    _put(L, {"outcome": "passed"})
    _put(L, {"outcome": "passed"})
    tmps = [(p, f) for p, f in seen if ".patch.json." in p]
    assert len(tmps) == 2 and tmps[0][0] != tmps[1][0]
    for _p, f in tmps:
        assert f & os.O_EXCL and f & os.O_NOFOLLOW and f & os.O_CREAT


def test_previous_status_is_not_read_through_a_symlink(L, tmp_path):
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"outcome": "failed", "pending": True, "reboot_needed": True}))
    os.symlink(other, L.ROOT_STATUS / "patch.json")
    assert patch._read(L) == {}


# ------------------------------------- r9 C1 / I1: the board cannot fake, hang or redirect patch


def _bounded(fn, limit=5.0):
    box: dict = {}

    def go_():
        try:
            box["v"] = fn()
        except BaseException as e:  # noqa: BLE001 - handed back to the test
            box["e"] = e

    t = threading.Thread(target=go_, daemon=True)
    t.start()
    t.join(limit)
    assert not t.is_alive(), f"still blocked after {limit} s"
    if "e" in box:
        raise box["e"]
    return box["v"]


def test_a_status_file_in_the_boards_dir_is_never_read(L):
    """r9 I1: the board rewrote patch.json to "passed" to stop the restart chain. The status now
    lives in root's ROOT_STATUS; a patch.json the board puts in its own STATUS_DIR is ignored."""
    (L.ROOT_STATUS / "patch.json").write_text(json.dumps({"outcome": "failed", "reason": "r"}))
    (L.STATUS_DIR / "patch.json").write_text(json.dumps({"outcome": "passed"}))
    rc, lr = go(L, Runner(sim=b""))
    assert rc == 0 and "rc-service autohotfix-board restart" in lr.calls  # R18 chain ran
    assert json.loads((L.STATUS_DIR / "patch.json").read_text()) == {"outcome": "passed"}


@pytest.mark.parametrize("shape", ["fifo", "symlink", "dir", "dev-zero"])
def test_engine_lock_that_is_not_a_file_is_did_not_run_fast(L, tmp_path, shape):
    L.ENGINE_LOCK.unlink()
    victim = tmp_path / "victim"
    victim.write_text("x")
    if shape == "fifo":
        os.mkfifo(L.ENGINE_LOCK)
    elif shape == "symlink":
        os.symlink(victim, L.ENGINE_LOCK)
    elif shape == "dir":
        L.ENGINE_LOCK.mkdir()
    else:
        os.symlink("/dev/zero", L.ENGINE_LOCK)
    rc, lr = _bounded(lambda: go(L))
    assert rc == 2 and lr.calls == []
    d = status(L)
    assert d["outcome"] == "did_not_run" and d["reason"].startswith("engine lock")
    assert victim.read_text() == "x"


def test_symlinked_status_dir_is_did_not_run_and_nothing_is_made_there(L, tmp_path):
    sink = tmp_path / "sink"
    sink.mkdir()
    (sink / "engine.lock").write_bytes(b"")
    L.ENGINE_LOCK.unlink()
    L.STATUS_DIR.rmdir()
    os.symlink(sink, L.STATUS_DIR)
    rc, lr = go(L)
    assert rc == 2 and lr.calls == [] and status(L)["outcome"] == "did_not_run"
    assert sorted(p.name for p in sink.iterdir()) == ["engine.lock"]


def test_symlinked_root_status_dir_records_nothing_through_it(L, tmp_path, capsys):
    sink = tmp_path / "sink"
    sink.mkdir()
    L.ROOT_STATUS.rmdir()
    os.symlink(sink, L.ROOT_STATUS)
    rc, lr = go(L, Runner(sim=b""))
    assert rc == 2 and list(sink.iterdir()) == [] and lr.calls == []
    assert "did not run" in capsys.readouterr().err


def test_fifo_or_oversize_previous_status_is_no_status_and_never_hangs(L):
    os.mkfifo(L.ROOT_STATUS / "patch.json")
    assert _bounded(lambda: patch._read(L)) == {}
    (L.ROOT_STATUS / "patch.json").unlink()
    (L.ROOT_STATUS / "patch.json").write_bytes(b" " * (rootio.CAP + 1))
    assert patch._read(L) == {}


def test_fifo_certificate_fails_verify_without_hanging(tmp_path):
    L = layout.under(tmp_path)
    L.TLS_DIR.mkdir(parents=True)
    os.mkfifo(L.TLS_DIR / tls.CRT_NAME)
    why = _bounded(lambda: patch._verify(L, Clock(), good_fetch))
    assert why is not None and why.startswith("verify: certificate unreadable")


def test_verify_host_is_never_raw_certificate_text():
    """r9 M3: a board-chosen SAN went raw into the loopback request's Host line."""
    bad = "x.lan\r\nX-Evil: 1"
    assert patch._host(tls.CertInfo(FP, (bad, "ahf.lan"), (), "n")) == "ahf.lan"
    assert patch._host(tls.CertInfo(FP, (bad,), ("192.0.2.5",), "n")) == "192.0.2.5"
    assert patch._host(tls.CertInfo(FP, (bad,), ("x\r\n",), "n")) == "localhost"
    with pytest.raises(ValueError, match="unsafe Host"):
        patch.https_fetch(bad, port=9)  # refused before any connection


def test_https_fetch_refuses_below_tls_1_2(monkeypatch):
    """The loopback check states its TLS floor instead of relying on the build's defaults."""
    seen: list = []

    def spy(self, *a, **kw):
        seen.append(self.minimum_version)
        raise ssl.SSLError("stop before the handshake")

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", spy)
    with socket.create_server(("127.0.0.1", 0)) as srv, pytest.raises(ssl.SSLError):
        patch.https_fetch("localhost", port=srv.getsockname()[1])
    assert seen == [ssl.TLSVersion.TLSv1_2]


def test_status_dir_not_the_boards_is_did_not_run(L, monkeypatch):
    """p26 review M3: the engine lock's STATUS_DIR must be owned by the board (or root)."""
    real = rootio.open_dir
    seen: list = []

    def spy(path, **kw):
        seen.append((str(path), kw.get("owners"), kw.get("dev")))
        if kw.get("owners") and len(kw["owners"]) > 1:
            kw["owners"] = (os.geteuid() + 4242,)
        return real(path, **kw)

    monkeypatch.setattr(rootio, "open_dir", spy)
    rc, lr = go(L)
    assert rc == 2 and lr.calls == []
    d = status(L)
    assert d["outcome"] == "did_not_run" and "owned by" in d["reason"]
    assert any(p == "appliance" and o and dev is not None for p, o, dev in seen)


def _apk_sim(names: list[str]) -> bytes:
    """apk's own counter: the index is right-aligned to the width of the total, "( 1/12)" and
    "(  7/100)" (launch review r5: a 2-digit total hid items 1-9 from the parse)."""
    n = len(names)
    w = len(str(n))
    return b"".join(
        f"({i:>{w}}/{n}) Upgrading {name} (1-r0 -> 2-r0)\n".encode()
        for i, name in enumerate(names, 1)
    )


@pytest.mark.parametrize("total", [9, 10, 12, 27, 100, 123])
@pytest.mark.parametrize("kernel_at", ["first", "late"])
def test_padded_apk_counter_finds_every_change_and_the_kernel(L, total, kernel_at):
    names = [f"pkg{i}" for i in range(total - 1)]
    names.insert(0 if kernel_at == "first" else total - 2, "linux-virt")
    rc, _ = go(L, Runner(sim=_apk_sim(names)))
    d = status(L)
    assert rc == 0
    assert d["changed"] == names
    assert d["reboot_needed"] is True


def test_padded_counter_parse_directly():
    assert patch._changes(b"( 1/12) Upgrading linux-virt (1-r0 -> 2-r0)\n") == ["linux-virt"]
    assert patch._changes(b"(  3/100) Installing zlib (1-r0)\n") == ["zlib"]


@pytest.mark.parametrize("verb", ["Upgrading", "Downgrading", "Replacing", "Reinstalling",
                                  "Installing", "Purging"])  # fmt: skip
def test_every_apk_change_verb_counts_and_a_kernel_one_sets_reboot_needed(L, verb):
    """G1 fix round 1 (launch review r5): apk-tools 3.0.11's change verbs (read with `strings`
    from the cached libapk.so.3.0.0): Installing, Upgrading, Downgrading, Replacing,
    Reinstalling, Purging. A kernel change of any kind sets reboot_needed."""
    sim = SIM.replace(b"/3)", b"/4)") + f"(4/4) {verb} linux-virt (1-r0 -> 1-r0)\n".encode()
    rc, _ = go(L, Runner(sim=sim))
    d = status(L)
    assert rc == 0 and "linux-virt" in d["changed"] and d["reboot_needed"] is True


def test_pinning_only_and_skipped_lines_are_not_changes():
    """`Updating pinning` changes no installed file, and a `[APK unavailable, skipped]` line
    did not run: neither is a change."""
    sim = (b"(1/2) Updating pinning linux-virt (1-r0)\n"
           b"(2/2) [APK unavailable, skipped] Reinstalling linux-virt (1-r0)\n")  # fmt: skip
    assert patch._changes(sim) == []


def _locked_night(L, clock=None):
    """One nightly run while a board engine pass holds the lock the whole time."""
    fd = os.open(L.ENGINE_LOCK, os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        rc, lr = go(L, clock=clock or Clock())
        # R6: root never steals the lock: the holder still has it after root gave up
        probe = os.open(L.ENGINE_LOCK, os.O_RDONLY)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(probe)
    finally:
        os.close(fd)
    assert rc == 2 and lr.calls == []
    return status(L)


def test_lock_blocked_nights_count_and_reset(L):
    """Ruling R6: each night the engine lock blocks the patch adds one to `lock_blocked_nights`;
    any other result (passed, failed, another did_not_run) sets it back to 0."""
    assert _locked_night(L)["lock_blocked_nights"] == 1
    assert _locked_night(L)["lock_blocked_nights"] == 2
    assert _locked_night(L)["lock_blocked_nights"] == 3
    go(L, Runner(sim=b""))
    d = status(L)
    assert d["outcome"] == "passed" and d["lock_blocked_nights"] == 0
    assert _locked_night(L)["lock_blocked_nights"] == 1
    L.ENGINE_LOCK.unlink()  # another did_not_run reason breaks the streak
    go(L)
    assert status(L)["reason"] == "not set up yet" and status(L)["lock_blocked_nights"] == 0
    L.ENGINE_LOCK.write_bytes(b"")
    _locked_night(L)
    go(L, Runner(fail={"apk update": b"down\n"}))
    assert status(L)["outcome"] == "failed" and status(L)["lock_blocked_nights"] == 0


def test_lock_blocked_nights_kept_beside_a_standing_failure(L):
    """A failure stays on the file (did_not_run adds last_attempt); the count still moves."""
    go(L, Runner(fail={"apk update": b"down\n"}))
    assert _locked_night(L)["lock_blocked_nights"] == 1
    d = _locked_night(L)
    assert d["outcome"] == "failed" and d["lock_blocked_nights"] == 2
    assert d["last_attempt"]["reason"] == "engine pass running"


@pytest.mark.parametrize("bad", [True, -3, "7", 1.5, None, 10**12])
def test_lock_blocked_nights_from_a_bad_previous_value(L, bad):
    """A malformed previous count is never trusted: it restarts at 1 (a huge one is capped)."""
    _locked_night(L)
    d = status(L)
    d["lock_blocked_nights"] = bad
    (L.ROOT_STATUS / "patch.json").write_text(json.dumps(d))
    n = _locked_night(L)["lock_blocked_nights"]
    assert n == (patch.LOCK_BLOCKED_CAP if bad == 10**12 else 1)


def test_simulate_output_over_the_cap_is_failed_and_upgrades_nothing(L):
    """p27 G5 E: the runner caps output; a cut-off `--simulate` list could hide a kernel, so it is
    a failure and `apk upgrade` never runs."""

    class Big(Runner):
        def run(self, argv, *a, **k):
            r = super().run(argv, *a, **k)
            if argv == ["apk", "upgrade", "--simulate"]:
                return Result(0, r.stdout, b"", overflow=True)
            return r

    rc, lr = go(L, Big())
    assert rc == 1 and "apk upgrade" not in lr.calls
    d = status(L)
    assert d["outcome"] == "failed" and d["reason"] == "apk upgrade --simulate: output too large"


# ---- decision 0081 r1: patch.log and running-patch.json, root's, beside patch.json ----


def main_go(L, lr=None, fetch=good_fetch):
    lr = lr or Runner()
    return patch.main(L, lr, clock=Clock(), fetch=fetch), lr


def test_patch_log_and_marker_are_roots_0640_group_autohotfix(L, monkeypatch):
    """0081 r1: patch writes patch.log and running-patch.json in ROOT_STATUS, root:autohotfix
    0640 like patch.json; the marker exists while apk runs and is gone after."""
    groups: list[str] = []
    monkeypatch.setattr(rootio, "gid_of", lambda g: (groups.append(g), os.getegid())[1])
    seen = []

    class R(Runner):
        def run(self, argv, *a, **k):
            m = L.ROOT_STATUS / "running-patch.json"
            seen.append((json.loads(m.read_text()), stat.S_IMODE(m.stat().st_mode)))
            return super().run(argv, *a, **k)

    rc, lr = main_go(L, R(sim=b""))
    assert rc == 0 and len(seen) == len(lr.calls) == 2
    doc, mode = seen[0]
    assert doc["job"] == "patch" and doc["pid"] == os.getpid() and doc["started"]
    assert mode == 0o640
    assert sorted(p.name for p in L.ROOT_STATUS.iterdir()) == ["patch.json", "patch.log"]
    log = L.ROOT_STATUS / "patch.log"
    assert stat.S_IMODE(log.stat().st_mode) == 0o640
    assert set(groups) == {"autohotfix"}
    lines = log.read_text().splitlines()
    assert " patch passed rc=0 started " in lines[0]
    assert any(ln.endswith(" patch $ apk update") for ln in lines)
    assert lines[-1].endswith(" patch passed: nothing to upgrade")
    assert sorted(p.name for p in L.STATUS_DIR.iterdir()) == ["engine.lock"]  # never the board's


def test_patch_marker_removed_when_the_run_raises(L, monkeypatch):
    def boom(*a, **k):
        assert (L.ROOT_STATUS / "running-patch.json").exists()
        raise RuntimeError("x")

    monkeypatch.setattr(patch, "run", boom)
    with pytest.raises(RuntimeError):
        main_go(L)
    assert not (L.ROOT_STATUS / "running-patch.json").exists()


def test_patch_log_failure_keeps_rc_and_marks_the_status(L, monkeypatch, capsys):
    (L.ROOT_STATUS / "patch.log").mkdir()  # cannot be appended to
    rc, _ = main_go(L, Runner(fail={"apk update": b"down\n"}))
    assert rc == 1
    d = status(L)
    assert d["outcome"] == "failed" and d["log"].startswith("not written: ")
    assert "patch" in capsys.readouterr().err


def test_patch_without_root_status_writes_no_log_or_marker(L, capsys):
    import shutil

    shutil.rmtree(L.ROOT_STATUS)
    rc, lr = main_go(L)
    assert rc == 2 and lr.calls == [] and not L.ROOT_STATUS.exists()
    assert sorted(p.name for p in L.STATUS_DIR.iterdir()) == ["engine.lock"]


def test_patch_never_writes_the_log_through_a_planted_symlink(L, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("root file\n")
    (L.ROOT_STATUS / "patch.log").symlink_to(victim)
    main_go(L, Runner(sim=b""))
    assert victim.read_text() == "root file\n"


def test_patch_log_tail_is_this_runs_result_not_an_older_file(L, monkeypatch):
    """Ruling 4: the outcome line comes from this run, never from a patch.json an earlier run
    left (here the status dir check fails after the marker: run writes nothing)."""
    (L.ROOT_STATUS / "patch.json").write_text(json.dumps(
        {"outcome": "passed", "reason": "an older night", "at": "2020-01-01T00:00:00Z"}))  # fmt: skip
    monkeypatch.setattr(patch, "run", lambda L_, lr, clock, fetch, report=None: 2)
    main_go(L)
    tail = (L.ROOT_STATUS / "patch.log").read_text().splitlines()[-1]
    assert "an older night" not in tail and tail.endswith(" patch outcome unknown")


def test_patch_log_tail_from_a_failed_run(L):
    main_go(L, Runner(fail={"apk update": b"down\n"}))
    lines = (L.ROOT_STATUS / "patch.log").read_text().splitlines()
    assert " patch failed rc=1 started " in lines[0]
    assert lines[-1].endswith(" patch failed: apk update: down")
