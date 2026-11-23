# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Runner tests: no network; subprocess.run is monkeypatched."""

from __future__ import annotations

import shlex
import subprocess

import pytest

from autohotfix.config.model import Apt, Host, Windows
from autohotfix.target.runner import FakeRunner, Result, SshRunner, TargetUnreachable

PATHV = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def make_host(ssh_user="root", sudo=False, addr="192.0.2.10") -> Host:
    return Host(
        id="web1.example.lan", addr=addr, ssh_user=ssh_user, sudo=sudo, os="debian",
        approved=True, paused_until=None, windows=Windows((), (), "UTC"),
        reboot="ask", reboot_group=None, hypervisor=None,
        apt=Apt(True, (), ()), trees=(), units=(), web=(), low_risk_during_watch=False,
    )  # fmt: skip


@pytest.fixture
def keys(tmp_path):
    k, kh = tmp_path / "id", tmp_path / "known_hosts"
    k.write_text("k")
    kh.write_text("h")
    return k, kh


class Capture:
    def __init__(self, result=None, exc=None):
        self.calls = []
        self.result = result or subprocess.CompletedProcess([], 0, b"out", b"err")
        self.exc = exc

    def __call__(self, args, **kw):
        self.calls.append((args, kw))
        if self.exc:
            raise self.exc
        return self.result


def patch(monkeypatch, **kw) -> Capture:
    cap = Capture(**kw)
    monkeypatch.setattr(subprocess, "run", cap)
    return cap


def prefix(keys, user="root", addr="192.0.2.10"):
    k, kh = keys
    return [
        "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={kh}", "-i", str(k), "-o", "ConnectTimeout=10",
        "-l", user, "--", addr,
    ]  # fmt: skip


def test_root_as_user_exact_argv(monkeypatch, keys):
    cap = patch(monkeypatch)
    r = SshRunner(make_host(), *keys).run(["pip", "list"], as_user="appowner")
    args, kw = cap.calls[0]
    remote = shlex.join(["env", "-i", PATHV, "LANG=C.UTF-8",
                         "runuser", "-u", "appowner", "--", "pip", "list"])  # fmt: skip
    assert args == [*prefix(keys), remote]
    assert kw["capture_output"] is True
    assert kw["env"] == {"PATH": kw["env"]["PATH"]} and kw["env"]["PATH"]
    assert r == Result(0, b"out", b"err", False)


def test_nonroot_sudo_as_user(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host("deploy", True), *keys).run(["id"], as_user="appowner")
    remote = shlex.join(["env", "-i", PATHV, "LANG=C.UTF-8",
                         "sudo", "-n", "-H", "-u", "appowner", "--", "id"])  # fmt: skip
    assert cap.calls[0][0] == [*prefix(keys, "deploy"), remote]


def test_as_user_none_root(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["uname", "-r"])
    assert cap.calls[0][0][-1] == shlex.join(["env", "-i", PATHV, "LANG=C.UTF-8", "uname", "-r"])


def test_nonroot_sudo_no_as_user(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host("deploy", True), *keys).run(["apt-get", "-s", "upgrade"])
    assert cap.calls[0][0][-1] == shlex.join(
        ["env", "-i", PATHV, "LANG=C.UTF-8", "sudo", "-n", "--", "apt-get", "-s", "upgrade"]
    )


def test_nonroot_no_sudo_no_as_user_runs_plain(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host("deploy", False), *keys).run(["id"])
    assert cap.calls[0][0][-1] == shlex.join(["env", "-i", PATHV, "LANG=C.UTF-8", "id"])


def test_nonroot_no_sudo_as_user_refused(monkeypatch, keys):
    cap = patch(monkeypatch)
    with pytest.raises(PermissionError):
        SshRunner(make_host("deploy", False), *keys).run(["id"], as_user="appowner")
    assert cap.calls == []


def test_home_added_to_env(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["pip", "-V"], as_user="appowner", home="/srv/appowner")
    assert cap.calls[0][0][-1] == shlex.join(
        ["env", "-i", PATHV, "LANG=C.UTF-8", "HOME=/srv/appowner",
         "runuser", "-u", "appowner", "--", "pip", "-V"]
    )  # fmt: skip


HOSTILE = ["; rm -rf /", "$(id)", "a b", "'", "line1\nline2", "`id`", "a'b\"c"]


def test_hostile_args_roundtrip(monkeypatch, keys):
    cap = patch(monkeypatch)
    argv = ["echo", *HOSTILE]
    SshRunner(make_host(), *keys).run(argv, as_user="appowner")
    remote = cap.calls[0][0][-1]
    wrapped = shlex.split(remote)
    assert wrapped[-len(argv) :] == argv
    assert wrapped == ["env", "-i", PATHV, "LANG=C.UTF-8",
                       "runuser", "-u", "appowner", "--", *argv]  # fmt: skip
    assert "'; rm -rf /'" in remote


def test_hostile_as_user_and_home_roundtrip(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["id"], as_user="x; y", home="/srv/h $(z)")
    w = shlex.split(cap.calls[0][0][-1])
    assert "x; y" in w and "HOME=/srv/h $(z)" in w


def test_dash_addr_still_after_double_dash(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(addr="-oProxyCommand=evil"), *keys).run(["id"])
    args = cap.calls[0][0]
    assert args[args.index("--") + 1] == "-oProxyCommand=evil"
    assert args.index("--") < args.index("-oProxyCommand=evil")


def test_rc_255_unreachable(monkeypatch, keys):
    patch(monkeypatch, result=subprocess.CompletedProcess([], 255, b"", b"no route"))
    with pytest.raises(TargetUnreachable) as ei:
        SshRunner(make_host(), *keys).run(["id"])
    assert ei.value.host_id == "web1.example.lan"
    assert "no route" in ei.value.stderr


def test_nonzero_rc_returned(monkeypatch, keys):
    patch(monkeypatch, result=subprocess.CompletedProcess([], 3, b"", b"bad"))
    assert SshRunner(make_host(), *keys).run(["false"]).rc == 3


def test_timeout_result(monkeypatch, keys):
    patch(monkeypatch, exc=subprocess.TimeoutExpired(["ssh"], 5, output=b"part", stderr=None))
    r = SshRunner(make_host(), *keys).run(["sleep", "9"], timeout=5)
    assert r.timed_out and r.rc == -1 and r.stdout == b"part" and r.stderr == b"timeout"


def test_timeout_and_input_passed(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["cat"], input=b"data", timeout=7.5)
    assert cap.calls[0][1]["timeout"] == 7.5 and cap.calls[0][1]["input"] == b"data"


def test_local_env_is_path_only(monkeypatch, keys):
    monkeypatch.setenv("SECRET_TOKEN", "x")
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys).run(["id"])
    assert set(cap.calls[0][1]["env"]) == {"PATH"}


@pytest.mark.parametrize("bad", [[], "ls", ["a\0b"], [1], ["ok", "x\0"]])
def test_bad_argv_valueerror(monkeypatch, keys, bad):
    cap = patch(monkeypatch)
    with pytest.raises(ValueError):
        SshRunner(make_host(), *keys).run(bad)
    assert cap.calls == []


def test_nul_in_as_user_or_home(monkeypatch, keys):
    patch(monkeypatch)
    r = SshRunner(make_host(), *keys)
    with pytest.raises(ValueError):
        r.run(["id"], as_user="a\0b")
    with pytest.raises(ValueError):
        r.run(["id"], home="/a\0b")


def test_missing_key_or_known_hosts(tmp_path, keys):
    k, kh = keys
    with pytest.raises(FileNotFoundError):
        SshRunner(make_host(), tmp_path / "nokey", kh)
    with pytest.raises(FileNotFoundError):
        SshRunner(make_host(), k, tmp_path / "nokh")


def test_connect_timeout_used(monkeypatch, keys):
    cap = patch(monkeypatch)
    SshRunner(make_host(), *keys, connect_timeout=3).run(["id"])
    assert "ConnectTimeout=3" in cap.calls[0][0]


# ---- FakeRunner ----


def test_fake_runner_in_order():
    ok = Result(0, b"a", b"", False)
    f = FakeRunner([(["ls"], None, ok), (["id"], "appowner", Result(1, b"", b"e", False))])
    assert f.run(["ls"]) == ok
    assert f.run(["id"], as_user="appowner").rc == 1
    f.assert_done()
    assert [c.argv for c in f.calls] == [["ls"], ["id"]]


def test_fake_runner_mismatch_argv():
    f = FakeRunner([(["ls"], None, Result(0, b"", b"", False))])
    with pytest.raises(AssertionError, match="expected"):
        f.run(["rm"])


def test_fake_runner_mismatch_user():
    f = FakeRunner([(["ls"], "a", Result(0, b"", b"", False))])
    with pytest.raises(AssertionError):
        f.run(["ls"], as_user="b")


def test_fake_runner_extra_call():
    with pytest.raises(AssertionError, match="unexpected"):
        FakeRunner([]).run(["ls"])


def test_fake_runner_unfinished():
    f = FakeRunner([(["ls"], None, Result(0, b"", b"", False))])
    with pytest.raises(AssertionError):
        f.assert_done()


def test_fake_runner_raises_exception_entry():
    f = FakeRunner([(["ls"], None, TargetUnreachable("h", "down"))])
    with pytest.raises(TargetUnreachable):
        f.run(["ls"])
    f.assert_done()


def test_fake_runner_expected_input():
    ok = Result(0, b"", b"", False)
    f = FakeRunner([(["cat"], None, ok, b"data")])
    f.run(["cat"], input=b"data")
    g = FakeRunner([(["cat"], None, ok, b"data")])
    with pytest.raises(AssertionError):
        g.run(["cat"], input=b"other")


def test_fake_runner_validates_argv():
    with pytest.raises(ValueError):
        FakeRunner([]).run(["a\0"])
