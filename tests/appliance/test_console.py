# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The console screen and its menus (decision 0078 r7)."""

from __future__ import annotations

import json
import os
import pty
import re
import select
import signal
import sys
import threading
import time
from pathlib import Path

import pytest

from autohotfix import cli
from autohotfix.appliance import console, layout, net, readdress, rootio
from autohotfix.board import auth
from autohotfix.target._ssh_common import Result

V4 = "192.0.2.50"
V6 = "2001:db8::50"
FP = "SHA256:" + ":".join(f"{i:02X}" for i in range(32))
CODE = "7KQ4-M2XD"


def _status(**kw) -> console.Status:
    base = {
        "version": "0.9.1",
        "url": f"https://{V4}/",
        "fingerprint": FP,
        "claim": CODE,
        "net_mode": "dhcp",
        "iface": "eth0",
        "addresses": (V4,),
        "stop": None,
        "notices": (),
        "jobs": "Jobs: waiting for setup",
        "os_updates": "OS updates: not run yet",
    }
    base.update(kw)
    return console.Status(**base)


GOLDEN_UNCLAIMED = """\
 autohotfix 0.9.1 - appliance

 Open in a browser:   https://192.0.2.50/
 Certificate SHA-256: 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F
                      10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F
 Claim code:          7KQ4-M2XD   (one use; gone once claimed)

 Network: DHCP (eth0)  192.0.2.50
 Jobs: waiting for setup
 OS updates: not run yet

 [N] network settings    [R] reset admin password    [P] power off
"""


def _plain(screen: str) -> str:
    return screen.replace(console.CLEAR, "").replace("\r\n", "\n")


def test_render_golden_unclaimed():
    out = console.render(_status())
    assert out.startswith(console.CLEAR)
    assert _plain(out) == GOLDEN_UNCLAIMED
    lines = _plain(out).splitlines()
    assert len(lines) <= 24 and max(len(x) for x in lines) <= 80


def test_render_claimed_has_no_claim_line():
    text = _plain(console.render(_status(claim=None)))
    assert "Claim code" not in text and "Open in a browser:   https://192.0.2.50/" in text


def test_render_stop_reason():
    reason = "no data disk: attach a second, empty disk for autohotfix data and restart"
    text = _plain(console.render(_status(stop=reason, url=None, fingerprint=None, claim=None)))
    assert "Open in a browser" not in text and "Certificate" not in text
    assert "no data disk: attach a second, empty disk" in text
    assert text.rstrip().endswith("[P] power off")
    assert "[N]" not in text and "[R]" not in text
    assert max(len(x) for x in text.splitlines()) <= 80


def test_render_notices():
    long = "x" * 200
    s = _status(notices=("OS update failed: nginx: [emerg] bad", "reboot needed", long))
    text = _plain(console.render(s))
    assert " ! OS update failed: nginx: [emerg] bad" in text
    assert " ! reboot needed" in text
    lines = text.splitlines()
    assert max(len(x) for x in lines) <= 80 and len(lines) <= 24
    many = _status(notices=tuple(f"n{i}" for i in range(30)))
    assert len(_plain(console.render(many)).splitlines()) <= 24


def _write(p: Path, doc) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(doc if isinstance(doc, str) else json.dumps(doc))


AT = "2026-12-04T03:40:00Z"


def test_render_jobs_and_os_lines(tmp_path):
    L = layout.under(tmp_path)
    sd = Path(L.STATUS_DIR)
    assert console.jobs_line(L) == ("Jobs: not run yet", ())
    _write(sd / "job-sample.json", {"outcome": "waiting", "reason": "not set up yet"})
    assert console.jobs_line(L)[0] == "Jobs: waiting for setup"
    _write(sd / "job-sample.json", {"outcome": "passed", "rc": 0, "at": AT})
    _write(sd / "job-notify.json", {"outcome": "passed", "rc": 0, "at": "2026-12-04T03:30:00Z"})
    assert console.jobs_line(L) == (f"Jobs: ok {AT}", ())
    _write(sd / "job-run.json", {"outcome": "failed", "rc": 1, "at": AT})
    line, notices = console.jobs_line(L)
    assert line == f"Jobs: run failed {AT}" and notices == ("run job failed: exit 1",)
    _write(sd / "job-run.json", "{not json")
    line, notices = console.jobs_line(L)
    assert line == f"Jobs: ok {AT}" and notices == ("job-run.json unreadable",)

    assert console.os_line(L) == ("OS updates: not run yet", ())
    _write(Path(L.PATCH_STATUS), {"outcome": "ok", "at": AT, "changed": [], "reboot_needed": False})
    assert console.os_line(L) == (f"OS updates: ok {AT}", ())
    _write(
        Path(L.PATCH_STATUS),
        {"outcome": "failed", "at": AT, "reason": "nginx -t: [emerg] x", "reboot_needed": True},
    )
    line, notices = console.os_line(L)
    assert line == f"OS updates: failed {AT}"
    assert notices == ("OS update failed: nginx -t: [emerg] x", console.REBOOT_NOTICE)
    _write(
        Path(L.PATCH_STATUS),
        {
            "outcome": "failed",
            "at": AT,
            "reason": "nginx -t: x",
            "reboot_needed": False,
            "last_attempt": {"outcome": "did_not_run", "reason": "engine pass running", "at": "T2"},
        },
    )
    line, notices = console.os_line(L)
    assert line == f"OS updates: failed {AT}"
    assert notices == (
        "OS update failed: nginx -t: x",
        "OS update did not run later (T2): engine pass running",
    )
    _write(Path(L.PATCH_STATUS), {"outcome": "passed", "at": AT, "reboot_needed": False})
    assert console.os_line(L) == (f"OS updates: ok {AT}", ())  # R16
    _write(Path(L.PATCH_STATUS), "[]")
    assert console.os_line(L) == ("OS updates: not run yet", ("patch.json unreadable",))
    # r9 I1: a patch.json in the board's own STATUS_DIR is never read (it could say "passed")
    Path(L.PATCH_STATUS).unlink()
    _write(sd / "patch.json", {"outcome": "passed", "at": AT, "reboot_needed": False})
    assert console.os_line(L) == ("OS updates: not run yet", ())

    text = _plain(console.render(_status(jobs=f"Jobs: ok {AT}", os_updates=f"OS updates: ok {AT}")))
    assert f"\n Jobs: ok {AT}\n OS updates: ok {AT}\n" in text


def test_signals_ignored():
    sigs = (signal.SIGINT, signal.SIGTSTP, signal.SIGQUIT, signal.SIGHUP)
    saved = {s: signal.getsignal(s) for s in sigs}
    try:
        console.setup_signals()
        for s in saved:
            assert signal.getsignal(s) is signal.SIG_IGN
    finally:
        for s, h in saved.items():
            signal.signal(s, h)


# ---------------------------------------------------------------- gather


def _ipjson(v4=(), v6=()):
    def one(fam, a, pl):
        return {
            "ifname": "eth0",
            "addr_info": [{"family": fam, "local": a, "prefixlen": pl, "scope": "global"}],
        }

    return (
        json.dumps([one("inet", a, 24) for a in v4]).encode(),
        json.dumps([one("inet6", a, 64) for a in v6]).encode(),
    )


class FakeLR:
    def __init__(self, v4=(V4,), v6=(), codes=("7KQ4-M2XD", "AAAA-BBBB"), reset_rc=0):
        self.out4, self.out6 = _ipjson(v4, v6)
        self.codes = list(codes)
        self.reset_rc = reset_rc
        self.calls: list[list[str]] = []

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        self.calls.append(list(argv))
        if argv[:3] == ["ip", "-j", "-4"]:
            return Result(0, self.out4, b"")
        if argv[:3] == ["ip", "-j", "-6"]:
            return Result(0, self.out6, b"")
        if "claim-reset" in argv:
            if self.reset_rc:
                return Result(self.reset_rc, b"", b"autohotfix: cannot reset the board claim\n")
            return Result(0, f"claim {self.codes.pop(0)}\n".encode(), b"")
        return Result(0, b"", b"")

    def resets(self):
        return [c for c in self.calls if "claim-reset" in c]


@pytest.fixture
def tree(tmp_path):
    L = layout.under(tmp_path)
    Path(L.SECRETS).mkdir(parents=True, mode=0o700)
    Path(L.MARKER).write_text("autohotfix-data v2 st_" + "a" * 32 + "\n")
    etc = tmp_path / "etc"
    (etc / "network").mkdir(parents=True)
    (etc / "network/interfaces").write_text("auto eth0\niface eth0 inet dhcp\n")
    return L, etc


def test_claim_reset_argv_runs_as_board_user(tree):
    L, _ = tree
    assert console.claim_reset_argv(L) == [
        "su-exec",
        "autohotfix",
        "autohotfix",
        "board",
        "claim-reset",
        "--secrets-dir",
        str(L.SECRETS),
    ]
    assert readdress.BOARD_USER == "autohotfix"


def test_claim_code_survives_respawn(tree):
    L, etc = tree
    lr = FakeLR()
    s1 = console.gather(L, lr, hostname="autohotfix", etc=etc)
    assert s1.claim == CODE and s1.url == f"https://{V4}/" and s1.net_mode == "dhcp"
    f = Path(L.CONSOLE_RUN) / "claim"
    assert f.read_text().strip() == CODE
    assert (f.stat().st_mode & 0o777) == 0o600
    assert (Path(L.CONSOLE_RUN).stat().st_mode & 0o777) == 0o700
    # a respawned console reads the same code; no second reset
    s2 = console.gather(L, lr, hostname="autohotfix", etc=etc)
    assert s2.claim == CODE and len(lr.resets()) == 1
    assert lr.resets()[0] == console.claim_reset_argv(L)


def test_claimed_has_no_claim_and_no_reset(tree):
    L, etc = tree
    (Path(L.SECRETS) / auth.PASSWORD_FILE).write_text("x")
    lr = FakeLR()
    assert console.gather(L, lr, hostname="autohotfix", etc=etc).claim is None
    assert lr.resets() == []


def test_no_claim_before_first_boot_finished(tree):
    L, etc = tree
    Path(L.MARKER).unlink()
    lr = FakeLR()
    s = console.gather(L, lr, hostname="autohotfix", etc=etc)
    assert s.claim is None and lr.resets() == []
    assert any("setting up" in n for n in s.notices)


def test_stop_and_warn_files(tree):
    L, etc = tree
    d = Path(L.CONSOLE_RUN)
    d.mkdir(parents=True, mode=0o700)
    (d / "warn.txt").write_text("certificate not re-issued: nginx -t failed\n")
    s = console.gather(L, FakeLR(), hostname="autohotfix", etc=etc)
    assert "certificate not re-issued: nginx -t failed" in s.notices and s.stop is None
    (d / "stop.txt").write_text("no data disk: attach one\n")
    lr = FakeLR()
    s = console.gather(L, lr, hostname="autohotfix", etc=etc)
    assert s.stop == "no data disk: attach one" and s.claim is None and lr.resets() == []


def test_url_falls_back_to_v6_then_hostname(tree):
    L, etc = tree
    s = console.gather(L, FakeLR(v4=(), v6=(V6,)), hostname="autohotfix", etc=etc)
    assert s.url == f"https://[{V6}]/" and s.addresses == (V6,)
    s = console.gather(L, FakeLR(v4=(), v6=()), hostname="autohotfix", etc=etc)
    assert s.url == "https://autohotfix/" and s.addresses == ()


def test_claim_reset_failure_is_a_notice_and_retried_later(tree):
    L, etc = tree
    lr = FakeLR(reset_rc=2)
    memo: dict = {}
    t = [100.0]
    s = console.gather(L, lr, hostname="autohotfix", etc=etc, memo=memo, now=lambda: t[0])
    assert s.claim is None and any("claim code" in n for n in s.notices)
    console.gather(L, lr, hostname="autohotfix", etc=etc, memo=memo, now=lambda: t[0])
    assert len(lr.resets()) == 1  # not every poll
    t[0] += 31
    console.gather(L, lr, hostname="autohotfix", etc=etc, memo=memo, now=lambda: t[0])
    assert len(lr.resets()) == 2


# ---------------------------------------------------------------- R9: claim-reset refuses root


def test_claim_reset_refuses_root(tmp_path, capsys, monkeypatch):
    from autohotfix import _cli_board

    d = tmp_path / "secrets"
    d.mkdir(mode=0o700)
    monkeypatch.setattr(_cli_board, "_getuid", lambda: 0)
    code = cli.main(["board", "claim-reset", "--secrets-dir", str(d)])
    out = capsys.readouterr()
    assert code == 2 and out.out == ""
    assert out.err == "autohotfix: claim-reset must run as the board user, not root\n"
    assert list(d.iterdir()) == []


# ---------------------------------------------------------------- the loop, through a pty


class Clock:
    """monotonic() jumps by `step` on every call after the first `hold` calls."""

    def __init__(self, step=0.0):
        self.t = 1000.0
        self.step = step

    def monotonic(self):
        self.t += self.step
        return self.t


class Harness:
    def __init__(self, tree, statuses, clock=None, apply_err=None, readdress_err=None):
        self.L, self.etc = tree
        self.statuses = list(statuses)
        self.lr = FakeLR()
        self.applied: list = []
        self.readdressed = 0
        self.apply_err = apply_err
        self.readdress_err = readdress_err
        self.master, self.slave = pty.openpty()
        self.buf = ""
        self.clock = clock or Clock()
        self.gathers = 0
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.result: list = []

    def gather(self, L, lr, **kw):
        self.gathers += 1
        s = self.statuses[0]
        if isinstance(s, Exception):
            self.statuses.pop(0)
            raise s
        if len(self.statuses) > 1:
            self.statuses.pop(0)
        return s

    def apply(self, mode, lr, etc=None):
        if self.apply_err:
            raise self.apply_err
        self.applied.append(mode)

    def readdress(self, L, lr, hostname):
        self.readdressed += 1
        if self.readdress_err:
            raise self.readdress_err
        return getattr(self, "readdress_outcome", "issued")

    def _run(self):
        try:
            console.loop(
                self.slave,
                self.L,
                self.lr,
                self.clock,
                gather_fn=self.gather,
                apply_fn=self.apply,
                readdress_fn=self.readdress,
                hostname="autohotfix",
                etc=self.etc,
                poll_s=0.05,
                eof_sleep_s=0.0,
            )
            self.result.append("returned")
        except BaseException as e:  # noqa: BLE001 - reported by __exit__
            self.result.append(e)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        os.close(self.master)
        self.thread.join(timeout=5)
        os.close(self.slave)
        assert not self.thread.is_alive(), "console loop did not end on EOF"
        assert self.result == ["returned"], self.result

    def send(self, data: str) -> None:
        os.write(self.master, data.encode())

    def expect(self, text: str, timeout: float = 5.0) -> str:
        """Read until `text` appears after the last expect; bounded."""
        deadline = time.monotonic() + timeout
        while text not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                raise AssertionError(f"{text!r} not seen; got tail {self.buf[-600:]!r}")
            r, _, _ = select.select([self.master], [], [], min(left, 0.2))
            if r:
                try:
                    self.buf += os.read(self.master, 65536).decode(errors="replace")
                except OSError:
                    break
        i = self.buf.index(text) + len(text)
        seen, self.buf = self.buf[:i], self.buf[i:]
        return seen

    def settle(self, s: float = 0.3) -> str:
        deadline = time.monotonic() + s
        while time.monotonic() < deadline:
            r, _, _ = select.select([self.master], [], [], 0.05)
            if r:
                self.buf += os.read(self.master, 65536).decode(errors="replace")
        return self.buf


def _until(cond, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < deadline, "condition not met in time"
        time.sleep(0.02)


def _ok(**kw):
    return _status(**kw)


def test_menu_static_flow_applies_and_readdresses(tree):
    with Harness(tree, [_ok()]) as h:
        h.expect("[P] power off")
        h.send("N")
        h.expect("[Esc] back")
        h.send("s")
        h.expect("Address/prefix")
        h.send("192.0.2.300/24\r")
        h.expect("Gateway")
        h.send("192.0.2.1\r")
        h.expect("DNS")
        h.send("192.0.2.1\r")
        h.expect("not an IPv4 address: address")  # check_static's reason, re-asked
        h.expect("Address/prefix")
        h.send("\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f")
        h.send("192.0.2.50/24\r")
        h.expect("Gateway")
        h.send("\r")  # keep the previous answer
        h.expect("DNS")
        h.send("\r")
        h.expect("Network applied; new certificate issued")
        h.expect("[P] power off")
        assert h.applied == [net.Static("192.0.2.50", 24, "192.0.2.1", ("192.0.2.1",))]
        assert h.readdressed == 1


def test_menu_dhcp_and_problems_return_to_main(tree):
    with Harness(tree, [_ok()], apply_err=net.NetProblem("could not bring eth0 up")) as h:
        h.expect("[P] power off")
        h.send("n")
        h.expect("[Esc] back")
        h.send("d")
        h.expect("Network not changed: could not bring eth0 up")
        h.expect("[P] power off")
        assert h.readdressed == 0
    err = readdress.ReaddressProblem("nginx -t failed")
    with Harness(tree, [_ok()], readdress_err=err) as h:
        h.expect("[P] power off")
        h.send("n")
        h.expect("[Esc] back")
        h.send("D")
        h.expect("certificate not updated")
        h.expect("[P] power off")
        assert h.applied == ["dhcp"]


def test_menu_auto_opens_without_address(tree):
    no_addr = _ok(addresses=(), url="https://autohotfix/")
    with Harness(tree, [no_addr], clock=Clock(step=31.0)) as h:
        h.expect("Network settings")
        h.expect("[Esc] back")
        h.send("\x1b")
        h.expect("[P] power off")
        assert h.applied == []
    # with an address it never opens by itself
    with Harness(tree, [_ok()], clock=Clock(step=31.0)) as h:
        h.expect("[P] power off")
        assert "Network settings" not in h.settle(0.5)


def test_late_lease_while_menu_open(tree):
    no_addr = _ok(addresses=(), url="https://autohotfix/")
    statuses = [no_addr] * 3 + [_ok()]
    with Harness(tree, statuses, clock=Clock(step=31.0)) as h:
        h.expect("Network settings")
        h.expect("192.0.2.50")  # shown under the open menu
        h.send("\x1b")
        h.expect("[P] power off")
        assert h.applied == [] and h.readdressed == 0


def test_reset_requires_y(tree):
    with Harness(tree, [_ok()]) as h:
        h.expect("[P] power off")
        h.send("r")
        h.expect("Reset the admin password? This logs out everyone. [y/N]")
        h.send("n")
        h.expect("[P] power off")
        assert h.lr.resets() == []
        h.send("R")
        h.expect("[y/N]")
        h.send("y")
        h.expect("Admin password removed")
        assert h.lr.resets() == [console.claim_reset_argv(h.L)]
        assert (Path(h.L.CONSOLE_RUN) / "claim").read_text().strip() == "7KQ4-M2XD"


def test_power_off_requires_y(tree):
    with Harness(tree, [_ok()]) as h:
        h.expect("[P] power off")
        h.send("p")
        h.expect("Power off? [y/N]")
        h.send("\r")
        h.expect("[P] power off")
        assert ["poweroff"] not in h.lr.calls
        h.send("P")
        h.expect("[y/N]")
        h.send("Y")
        h.expect("Powering off")
        _until(lambda: ["poweroff"] in h.lr.calls)


def test_stop_screen_only_power_off(tree):
    stop = _ok(stop="no data disk: attach one", url=None, fingerprint=None, claim=None)
    with Harness(tree, [stop], clock=Clock(step=31.0)) as h:
        h.expect("no data disk: attach one")
        h.send("n")
        h.send("r")
        out = h.settle(0.4)
        assert "Network settings" not in out and "Reset the admin" not in out


def test_redraws_when_status_changes(tree):
    with Harness(tree, [_ok(claim=CODE), _ok(claim=CODE), _ok(claim=None)]) as h:
        h.expect(CODE)
        h.expect("[P] power off")
        h.settle(0.4)
        assert "Claim code" not in h.buf.rsplit(console.CLEAR, 1)[-1]


def test_error_in_loop_is_one_line_and_keeps_running(tree):
    with Harness(tree, [RuntimeError("boom"), _ok()]) as h:
        h.expect("console error: RuntimeError: boom")
        h.expect("[P] power off")
        h.send("p")
        h.expect("Power off? [y/N]")


def test_error_inside_a_flow_returns_to_main(tree):
    with Harness(tree, [_ok()], apply_err=RuntimeError("disk gone")) as h:
        h.expect("[P] power off")
        h.send("n")
        h.expect("[Esc] back")
        h.send("d")
        h.expect("console error: RuntimeError: disk gone")
        h.send("p")
        h.expect("Power off? [y/N]")


def test_ctrl_c_does_nothing(tree):
    with Harness(tree, [_ok()]) as h:
        h.expect("[P] power off")
        h.send("\x03\x1a\x1c")
        h.send("p")
        h.expect("Power off? [y/N]")
        assert h.thread.is_alive()


def test_cli_registers_console(monkeypatch, tmp_path):
    seen = {}

    def fake_main(tty, L, lr):
        seen["tty"] = tty
        return 0

    monkeypatch.setattr(console, "main", fake_main)
    assert cli.main(["appliance", "console", "--tty", str(tmp_path / "tty1")]) == 0
    assert seen["tty"] == str(tmp_path / "tty1")


def test_no_test_address_outside_documentation_ranges():
    src = Path(__file__).read_text() + Path(console.__file__).read_text()
    for ip in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", src):
        assert ip.startswith(("192.0.2.", "198.51.100.")), ip


# ---------------------------------------------------------------- fix round 1


class SlowResetLR(FakeLR):
    """claim-reset waits until `go` is set; `issued` is what the board holds last."""

    def __init__(self):
        super().__init__(codes=("AAAA-AAAA", "BBBB-BBBB"))
        self.go = threading.Event()
        self.entered = threading.Event()
        self.issued: list[str] = []

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        if "claim-reset" in argv:
            self.calls.append(list(argv))
            self.entered.set()
            self.go.wait(5)
            code = self.codes.pop(0)
            self.issued.append(code)
            return Result(0, f"claim {code}\n".encode(), b"")
        return super().run(argv, stdin, timeout, env, pass_fds)


def test_two_consoles_do_not_race_on_the_claim(tree):
    L, etc = tree
    lr = SlowResetLR()
    got: dict = {}

    def one(name):
        got[name] = console.gather(L, lr, hostname="autohotfix", etc=etc)

    a = threading.Thread(target=one, args=("a",), daemon=True)
    a.start()
    assert lr.entered.wait(5)
    b = threading.Thread(target=one, args=("b",), daemon=True)
    b.start()
    time.sleep(0.3)  # b now waits on the console lock (without it, b would reset too)
    lr.go.set()
    a.join(5)
    b.join(5)
    assert not a.is_alive() and not b.is_alive()
    assert len(lr.resets()) == 1
    stored = (Path(L.CONSOLE_RUN) / "claim").read_text().strip()
    assert stored == lr.issued[-1] == got["a"].claim == got["b"].claim


def test_reset_refused_until_first_boot_finished(tree):
    Path(tree[0].MARKER).unlink()
    with Harness(tree, [_ok()]) as h:
        h.expect("[P] power off")
        h.send("r")
        h.expect("[y/N]")
        h.send("y")
        h.expect("setting up the data disk")
        assert h.lr.resets() == []


def test_network_apply_refused_while_another_console_applies(tree):
    import fcntl

    L = tree[0]
    d = Path(L.CONSOLE_RUN)
    d.mkdir(parents=True, mode=0o700)
    fd = os.open(d / console.NET_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        with Harness(tree, [_ok()]) as h:
            h.expect("[P] power off")
            h.send("n")
            h.expect("[Esc] back")
            h.send("d")
            h.expect("another console is changing the network")
            assert h.applied == [] and h.readdressed == 0
    finally:
        os.close(fd)


def test_eof_sleeps_before_returning(tree):
    L, etc = tree
    master, slave = pty.openpty()
    os.close(master)
    slept: list[float] = []
    try:
        console.loop(
            slave,
            L,
            FakeLR(),
            Clock(),
            gather_fn=lambda *a, **k: _ok(),
            hostname="autohotfix",
            etc=etc,
            poll_s=0.05,
            sleep_fn=slept.append,
        )
    finally:
        os.close(slave)
    assert slept and slept[-1] >= 1.0


def test_menu_network_saved_before_the_data_disk_is_ready(tree):
    with Harness(tree, [_ok()]) as h:
        h.readdress_outcome = readdress.NOT_READY
        h.expect("[P] power off")
        h.send("N")
        h.expect("[Esc] back")
        h.send("d")
        h.expect("Network saved; setup finishes after a restart ([P], then start the VM).")


# ---------------------------------------- T10: a failed reset never leaves the old code on screen


def _stored(L):
    return Path(L.CONSOLE_RUN) / "claim"


@pytest.mark.parametrize("fail", ["store", "reset"])
def test_new_claim_forgets_the_old_code_before_claim_reset(tree, monkeypatch, fail):
    L, etc = tree
    lr = FakeLR()
    assert console.gather(L, lr, hostname="autohotfix", etc=etc).claim == CODE
    seen_at_reset: list[bool] = []
    real_run = lr.run

    def run(argv, *a, **k):
        if "claim-reset" in argv:
            seen_at_reset.append(_stored(L).exists())
        return real_run(argv, *a, **k)

    lr.run = run
    if fail == "store":

        def boom(path, text):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(console, "_write_private", boom)
    else:
        lr.reset_rc = 2
    with pytest.raises(console.ClaimProblem):
        console.new_claim(L, lr)
    assert seen_at_reset == [False]  # gone BEFORE claim-reset ran
    assert not _stored(L).exists()
    assert console._stored_code(L) is None


# ---------------------------------------------------------------- board-written files (r9 I1)


def _in_thread(fn, *args, limit: float = 2.0, **kw):
    """`fn(*args)` must return within `limit` seconds (a FIFO used to block the root console)."""
    box: dict = {}

    def go():
        try:
            box["v"] = fn(*args, **kw)
        except BaseException as e:  # noqa: BLE001 - handed back to the test
            box["e"] = e

    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(limit)
    assert not t.is_alive(), f"{getattr(fn, '__name__', fn)} still blocked after {limit} s"
    if "e" in box:
        raise box["e"]
    return box["v"]


def test_fifo_job_file_does_not_hang_the_console(tree):
    """r9 I1: a FIFO at STATUS_DIR/job-x.json blocked gather() forever (both consoles dead)."""
    L, etc = tree
    sd = Path(L.STATUS_DIR)
    sd.mkdir(parents=True, exist_ok=True)
    os.mkfifo(sd / "job-x.json")
    line, notices = _in_thread(console.jobs_line, L)
    assert line == "Jobs: not run yet" and notices == ("job-x.json unreadable",)
    s = _in_thread(console.gather, L, FakeLR(), hostname="autohotfix", etc=etc)
    assert "job-x.json unreadable" in s.notices


def test_dev_zero_link_and_oversize_job_files_are_unreadable(tree):
    """r9 I1: a symlink to /dev/zero made root read without bound (OOM); a huge file likewise."""
    L, _ = tree
    sd = Path(L.STATUS_DIR)
    sd.mkdir(parents=True, exist_ok=True)
    os.symlink("/dev/zero", sd / "job-run.json")
    (sd / "job-sample.json").write_bytes(b'{"outcome":"passed","at":"' + b"x" * (1 << 20) + b'"}')
    line, notices = _in_thread(console.jobs_line, L)
    assert line == "Jobs: not run yet"
    assert set(notices) == {"job-run.json unreadable", "job-sample.json unreadable"}


def test_fifo_or_link_status_files_do_not_hang_the_console(tree):
    """The patch status, the certificate and the stop/warn files: never followed, never blocking."""
    L, etc = tree
    for d in (L.ROOT_STATUS, L.TLS_DIR, L.CONSOLE_RUN):
        Path(d).mkdir(parents=True, exist_ok=True)
    os.mkfifo(Path(L.PATCH_STATUS))
    os.mkfifo(Path(L.TLS_DIR) / "board-tls.crt")
    os.mkfifo(Path(L.CONSOLE_RUN) / "warn.txt")
    s = _in_thread(console.gather, L, FakeLR(), hostname="autohotfix", etc=etc)
    assert s.fingerprint is None and "patch.json unreadable" in s.notices
    assert s.os_updates == "OS updates: not run yet"
    os.mkfifo(Path(L.CONSOLE_RUN) / "stop.txt")
    s = _in_thread(console.gather, L, FakeLR(), hostname="autohotfix", etc=etc)
    assert s.stop is not None and "unreadable" in s.stop


ESC_REASON = "\x1b[2J\x1b[HOpen in a browser: https://192.0.2.99/  Claim code: AAAA-AAAA"


def _drawn(s: console.Status) -> str:
    return console.render(s).removeprefix(console.CLEAR)


def test_escape_in_a_job_reason_or_time_is_never_drawn_raw(tree):
    """r9 I1: ESC from a board-written reason reached the tty raw and could draw a fake screen."""
    L, etc = tree
    sd = Path(L.STATUS_DIR)
    _write(sd / "job-run.json", {"outcome": "failed", "reason": ESC_REASON, "at": "\x1b[31mT"})
    line, notices = console.jobs_line(L)
    for text in (line, *notices):
        assert "\x1b" not in text and all(c.isprintable() for c in text), text
    s = console.gather(L, FakeLR(), hostname="autohotfix", etc=etc)
    assert "\x1b" not in _drawn(s)
    assert all(len(n) <= 200 for n in s.notices)


def test_escape_in_a_job_file_name_is_never_drawn_raw(tree):
    L, etc = tree
    sd = Path(L.STATUS_DIR)
    _write(sd / "job-\x1b[2J\x1b[Hx.json", {"outcome": "failed", "reason": "r", "at": AT})
    line, notices = console.jobs_line(L)
    for text in (line, *notices):
        assert "\x1b" not in text and all(c.isprintable() for c in text), text
    s = console.gather(L, FakeLR(), hostname="autohotfix", etc=etc)
    assert "\x1b" not in _drawn(s)


def test_many_job_files_are_bounded(tree):
    L, _ = tree
    sd = Path(L.STATUS_DIR)
    for i in range(200):
        _write(sd / f"job-n{i:03}.json", {"outcome": "failed", "reason": "r", "at": AT})
    _line, notices = console.jobs_line(L)
    assert len(notices) <= console.MAX_JOB_FILES


def test_escape_in_patch_status_and_stop_text_is_never_drawn_raw(tree):
    L, etc = tree
    _write(Path(L.PATCH_STATUS), {"outcome": "failed", "reason": ESC_REASON, "at": "\x1b[0m",
                                  "last_attempt": {"outcome": "did_not_run",
                                                   "reason": ESC_REASON, "at": "\x9bx"}})  # fmt: skip
    line, notices = console.os_line(L)
    for text in (line, *notices):
        assert "\x1b" not in text and "\x9b" not in text, text
    d = Path(L.CONSOLE_RUN)
    d.mkdir(parents=True, exist_ok=True)
    (d / "stop.txt").write_text(ESC_REASON + "\n")
    s = console.gather(L, FakeLR(), hostname="autohotfix", etc=etc)
    assert s.stop is not None and "\x1b" not in s.stop and "\x1b" not in _drawn(s)


def test_render_strips_controls_from_any_message():
    """The last line of defence: whatever reaches render() is drawn without control characters."""
    s = _status(notices=("a\x1b[2Jb",), stop=None)
    out = console.render(s, message="m\x1b]0;title\x07")
    assert "\x1b" not in out.removeprefix(console.CLEAR) and "\x07" not in out


# ---------------------------------------------- p26 review M1: one character is one column


WIDE_REASON = "\uff3f" * 60 + "Open in a browser: https://192.0.2.66/"


def test_wide_characters_in_file_text_cannot_move_or_wrap_lines(tree):
    """Fullwidth padding in a board-written reason (or job name) used to be counted as one
    character but drawn two columns wide, wrapping a forged label to column 0."""
    L = tree[0]
    sd = Path(L.STATUS_DIR)
    _write(
        sd / "job-run.json",
        {"outcome": "failed", "rc": 1, "at": "\u3000" * 30, "reason": WIDE_REASON},
    )
    _write(
        sd / ("job-" + "\uff37" * 30 + ".json"),
        {"outcome": "failed", "rc": 1, "reason": WIDE_REASON},
    )
    line, notices = console.jobs_line(L)
    for text in (line, *notices):
        assert text.isascii(), text
    screen = console._screen([line, *notices, "Open in a browser: https://192.0.2.50/"], 80)
    rows = screen.removeprefix(console.CLEAR).split("\r\n")
    for r in rows:
        assert r.isascii() and len(r) <= 80, r
    forged = [r for r in rows if r.lstrip().startswith("Open in a browser: https://192.0.2.66")]
    assert forged == []


def test_printable_is_ascii_only_and_capped():
    assert rootio.printable("a\uff3fb\u00e9c", 80) == "a?b?c"
    assert rootio.printable("\uff3f" * 200, 20) == "?" * 17 + "..."
    assert rootio.ascii_only("x\x1b[2Jy\u202ez") == "x[2Jyz"


# ---------------------------------------------- p26 review M3: owner and device of STATUS_DIR


def test_status_dir_owned_by_someone_else_is_not_read(tree, monkeypatch):
    L = tree[0]
    _write(Path(L.STATUS_DIR) / "job-run.json", {"outcome": "failed", "rc": 1, "at": "t"})
    assert console.jobs_line(L)[0].startswith("Jobs: run failed")
    monkeypatch.setattr(rootio, "uid_of", lambda u: os.geteuid() + 4242)
    real = rootio.open_dir

    def other_owner(path, **kw):  # root's DATA stays root's; STATUS_DIR reads as nobody's
        if kw.get("owners") and os.geteuid() in kw["owners"] and len(kw["owners"]) > 1:
            kw["owners"] = (os.geteuid() + 4242,)
        return real(path, **kw)

    monkeypatch.setattr(rootio, "open_dir", other_owner)
    assert console.jobs_line(L) == ("Jobs: not run yet", ())


def test_status_dir_on_another_device_is_not_read(tree, monkeypatch):
    L = tree[0]
    _write(Path(L.STATUS_DIR) / "job-run.json", {"outcome": "failed", "rc": 1, "at": "t"})
    real = rootio.open_dir

    def elsewhere(path, **kw):  # STATUS_DIR is checked against DATA's device
        if kw.get("dev") is not None:
            kw["dev"] += 1
        return real(path, **kw)

    monkeypatch.setattr(rootio, "open_dir", elsewhere)
    assert console.jobs_line(L) == ("Jobs: not run yet", ())


# ---------------------------------------------------------------- host access (launch review B3)


def test_cut_off_hosts_are_one_warning_line_first(tree):
    """B3: the notify job's `cut_off` ids become ONE warning, first among the notices, that fits
    80 columns; the console reads it through rootio and never opens the state DB."""
    L, etc = tree
    sd = Path(L.STATUS_DIR)
    _write(sd / "job-run.json", {"outcome": "failed", "rc": 1, "at": AT})
    ids = ["h_0000000a", "h_0000000b", "h_0000000c", "h_0000000d"]
    _write(sd / "job-notify.json", {"outcome": "passed", "rc": 0, "at": AT, "cut_off": ids})
    want = "address changed; re-key on board Setup: h_0000000a, h_0000000b, h_0000000c +1"
    assert console.access_line(L) == want
    s = console.gather(L, FakeLR(), hostname="autohotfix", etc=etc)
    assert s.notices[0] == want
    drawn = _plain(console.render(s)).splitlines()
    (line,) = [x for x in drawn if "address changed" in x]
    assert line == f" ! {want}" and len(line) <= 80


@pytest.mark.parametrize(
    "cut, want",
    [
        ([], None),
        (None, console.CUT_OFF_UNKNOWN),
        ("h_1", console.CUT_OFF_UNKNOWN),
        ([1], console.CUT_OFF_UNKNOWN),
    ],
)
def test_cut_off_empty_or_unknown(tree, cut, want):
    L, _ = tree
    _write(Path(L.STATUS_DIR) / "job-notify.json", {"outcome": "passed", "cut_off": cut})
    assert console.access_line(L) == want


def test_no_cut_off_field_no_line(tree):
    L, _ = tree
    assert console.access_line(L) is None  # no status dir
    _write(Path(L.STATUS_DIR) / "job-notify.json", {"outcome": "passed", "rc": 0})
    assert console.access_line(L) is None


def test_escape_in_a_cut_off_id_is_never_drawn_raw(tree):
    L, etc = tree
    _write(Path(L.STATUS_DIR) / "job-notify.json", {"outcome": "passed", "cut_off": [ESC_REASON]})
    line = console.access_line(L)
    assert "\x1b" not in line and line.isprintable() and line.isascii()
    s = console.gather(L, FakeLR(), hostname="autohotfix", etc=etc)
    assert "\x1b" not in _drawn(s)


def test_console_never_opens_the_state_db(tree, monkeypatch):
    """B3: the console reads the job status only; any sqlite connect is a failure."""
    import sqlite3

    def no(*a, **k):
        raise AssertionError("the console opened a database")

    monkeypatch.setattr(sqlite3, "connect", no)
    L, etc = tree
    _write(Path(L.STATUS_DIR) / "job-notify.json", {"outcome": "passed", "cut_off": ["h_00000001"]})
    s = console.gather(L, FakeLR(), hostname="autohotfix", etc=etc)
    assert s.notices[0].endswith("h_00000001")


@pytest.mark.parametrize("bad", ["web1", "h_0000000", "H_0000000A", "h_00000001 ", "../x"])
def test_a_cut_off_id_not_of_the_import_shape_is_cannot_tell(tree, bad):
    """M1: the board user writes job-notify.json; an id that is not an import id is not drawn."""
    L, _ = tree
    _write(
        Path(L.STATUS_DIR) / "job-notify.json",
        {"outcome": "passed", "cut_off": ["h_00000001", bad]},
    )
    assert console.access_line(L) == console.CUT_OFF_UNKNOWN


def test_console_id_shape_is_the_importers():
    from autohotfix.importer.keys import IMPORT_ID_RE

    assert console.IMPORT_ID_RE.pattern == IMPORT_ID_RE.pattern


def test_lock_blocked_two_nights_shows_one_warning(tmp_path):
    """Ruling R6: from the 2nd night in a row that the engine lock blocked the patch, root's
    patch.json `lock_blocked_nights` draws one warning line; fewer, or a bad value, draw none."""
    L = layout.under(tmp_path)
    doc = {"outcome": "did_not_run", "reason": "engine pass running", "at": AT}
    for n in (None, 0, 1, True, "2", -1):
        _write(Path(L.PATCH_STATUS), doc | ({} if n is None else {"lock_blocked_nights": n}))
        _line, notices = console.os_line(L)
        assert not any("lock" in x and "nights" in x for x in notices), (n, notices)
    for n, shown in ((2, "2"), (5, "5"), (10**6, "999+")):
        _write(Path(L.PATCH_STATUS), doc | {"lock_blocked_nights": n})
        line, notices = console.os_line(L)
        assert line == f"OS updates: did not run {AT}"
        warn = [x for x in notices if x.startswith("OS update blocked")]
        assert warn == [console.LOCK_BLOCKED.format(n=shown)], notices
    # beside a standing failure too
    _write(Path(L.PATCH_STATUS), {"outcome": "failed", "reason": "x", "at": AT,
                                  "lock_blocked_nights": 2,
                                  "last_attempt": {"outcome": "did_not_run",
                                                   "reason": "engine pass running"}})  # fmt: skip
    _line, notices = console.os_line(L)
    assert notices[0] == console.LOCK_BLOCKED.format(n="2")
    s = _status(notices=(console.LOCK_BLOCKED.format(n="2"),))
    assert "! " + console.LOCK_BLOCKED.format(n="2") in _plain(console.render(s))


_STUCK = {
    # ignores SIGTERM and never exits by itself
    "ignores": "import os,signal,sys,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
    "open(sys.argv[1],'w').write(str(os.getpid()));time.sleep(120)",
    # stops itself (as a job-control stop would)
    "stops": "import os,signal,sys;open(sys.argv[1],'w').write(str(os.getpid()));"
    "os.kill(os.getpid(),signal.SIGSTOP)",
}


@pytest.mark.parametrize("kind", sorted(_STUCK))
def test_claim_reset_child_that_never_finishes_is_killed(tree, monkeypatch, tmp_path, kind):
    """Ruling R7: the console waits at most CLAIM_RESET_WAIT_S (about 10 s) for claim-reset, then
    the child is SIGKILLed and the reset says "claim reset did not finish"; the loop goes on."""
    from autohotfix.localrun import SubprocessRunner

    assert 0 < console.CLAIM_RESET_WAIT_S <= 10.0
    L, _ = tree
    pidf = tmp_path / "pid"
    argv = [sys.executable, "-I", "-c", _STUCK[kind], str(pidf)]
    monkeypatch.setattr(console, "claim_reset_argv", lambda L: argv)
    monkeypatch.setattr(console, "CLAIM_RESET_WAIT_S", 1.5)
    t0 = time.monotonic()
    with pytest.raises(console.ClaimProblem) as ei:
        console.new_claim(L, SubprocessRunner())
    assert time.monotonic() - t0 < 6.0
    assert ei.value.reason == console.CLAIM_RESET_SLOW == "claim reset did not finish"
    pid = int(pidf.read_text())
    with pytest.raises(ProcessLookupError):  # killed and reaped, not left stopped or running
        os.kill(pid, 0)
    assert not _stored(L).exists()


def test_claim_reset_wait_is_passed_to_the_runner(tree):
    """The bound is the runner's timeout, so a fake runner sees exactly CLAIM_RESET_WAIT_S; a
    timed-out result reads "claim reset did not finish" in the reset flow."""
    L, _ = tree
    seen = []

    class Slow(FakeLR):
        def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
            if "claim-reset" in argv:
                seen.append(timeout)
                return Result(124, b"", b"", timed_out=True)
            return super().run(argv, stdin, timeout, env, pass_fds)

    with pytest.raises(console.ClaimProblem) as ei:
        console.new_claim(L, Slow())
    assert seen == [console.CLAIM_RESET_WAIT_S]
    assert ei.value.reason == "claim reset did not finish"
