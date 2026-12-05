# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Re-issuing the certificate when the address changes (decision 0078 r6)."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path

import pytest

from autohotfix.appliance import layout, readdress
from autohotfix.board import tls
from autohotfix.localrun import SubprocessRunner
from autohotfix.target._ssh_common import Result

HOST = "ahf"
V4 = "192.0.2.50"
V6 = "2001:db8::50"


def _ip(v4=(), v6=()):
    def one(fam, a, pl):
        return {
            "ifname": "eth0",
            "addr_info": [{"family": fam, "local": a, "prefixlen": pl, "scope": "global"}],
        }

    return (
        json.dumps([one("inet", a, 24) for a in v4]).encode(),
        json.dumps([one("inet6", a, 64) for a in v6]).encode(),
    )


class Runner:
    """ip/nginx/rc-service are faked; openssl really runs (writes only under tmp_path)."""

    def __init__(self, conf, v4=(V4,), v6=(), nginx_t_rc=0, running=True):
        self.conf = conf
        self.out4, self.out6 = _ip(v4, v6)
        self.nginx_t_rc = nginx_t_rc
        self.running = running
        self.calls: list[list[str]] = []
        self.conf_at_test: str | None = None
        self.run_dir: Path | None = None  # nginx's pid dir, checked when nginx -t runs
        self.run_dir_at_test: bool | None = None
        self.t_err: bytes | None = None  # nginx -t's exact output, when set
        self.real = SubprocessRunner()

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        self.calls.append(list(argv))
        if argv[0] == "openssl":
            return self.real.run(argv, stdin, timeout, env, pass_fds)
        if argv[:3] == ["ip", "-j", "-4"]:
            return Result(0, self.out4, b"")
        if argv[:3] == ["ip", "-j", "-6"]:
            return Result(0, self.out6, b"")
        if argv == ["nginx", "-t"]:
            self.conf_at_test = self.conf.read_text() if self.conf.exists() else None
            self.run_dir_at_test = self.run_dir is not None and self.run_dir.is_dir()
            if self.t_err is not None:
                return Result(1, b"", self.t_err)
            if self.nginx_t_rc:
                return Result(1, b"", b'nginx: [emerg] unknown directive "x"\nnginx: test failed\n')
            return Result(0, b"", b"")
        if argv == ["rc-service", "nginx", "status"]:
            return Result(0 if self.running else 3, b"", b"")
        return Result(0, b"", b"")

    def verbs(self):
        return [" ".join(c[:3]) for c in self.calls]


@pytest.fixture
def env(tmp_path):
    L = layout.under(tmp_path)
    L.SECRETS.mkdir(parents=True, mode=0o700)
    conf = tmp_path / "etc/nginx/http.d/autohotfix.conf"
    conf.parent.mkdir(parents=True)
    chowned: list[Path] = []
    return L, conf, chowned


def _go(env, rn, host=HOST):
    L, conf, chowned = env
    return readdress.run(L, rn, host, conf_path=conf, chown=chowned.append)


def test_new_lease_reissues_and_reloads(env):
    L, conf, chowned = env
    rn = Runner(conf)
    assert _go(env, rn) == "issued"
    v = rn.verbs()
    assert v.index("openssl req -x509") < v.index("nginx -t") < v.index("nginx -s reload")
    info = tls.read_cert(L.SECRETS)
    assert V4 in info.ips and set(info.dns) == {"ahf", "ahf.local"}
    assert {p.name for p in chowned} == {tls.KEY_NAME, tls.CRT_NAME}
    assert str(L.FRONT_SOCKET) in conf.read_text()
    assert rn.conf_at_test == conf.read_text()  # nginx -t saw the new config


def test_unchanged_does_nothing(env):
    _L, conf, _ = env
    assert _go(env, Runner(conf)) == "issued"
    rn = Runner(conf)
    before = conf.read_bytes()
    assert _go(env, rn) == "unchanged"
    assert not any(c[0] in ("openssl", "nginx", "rc-service") for c in rn.calls)
    assert conf.read_bytes() == before


def test_changed_address_replaces_cert(env):
    L, conf, _ = env
    _go(env, Runner(conf))
    rn = Runner(conf, v4=("192.0.2.77",))
    assert _go(env, rn) == "issued"
    assert tls.read_cert(L.SECRETS).ips == ("192.0.2.77",)
    assert any(p.name.startswith(tls.KEY_NAME + ".bak.") for p in L.SECRETS.iterdir())


def test_nginx_t_failure_keeps_old_conf(env):
    _L, conf, _ = env
    old = b"# old config \xe2\x9c\x93\nserver { listen 80; }\n"
    conf.write_bytes(old)
    os.chmod(conf, 0o640)
    rn = Runner(conf, nginx_t_rc=1)
    with pytest.raises(
        readdress.ReaddressProblem, match=r"nginx -t failed: nginx: \[emerg\] unknown"
    ):
        _go(env, rn)
    assert conf.read_bytes() == old
    assert ["nginx", "-s", "reload"] not in rn.calls
    assert ["rc-service", "nginx", "start"] not in rn.calls
    assert rn.conf_at_test != old.decode()  # the NEW config was what got tested
    assert not [p for p in conf.parent.iterdir() if p != conf]


def test_nginx_t_failure_without_old_conf_leaves_none(env):
    _L, conf, _ = env
    with pytest.raises(readdress.ReaddressProblem):
        _go(env, Runner(conf, nginx_t_rc=1))
    assert not conf.exists()


def test_v6_global_in_cert(env):
    L, conf, _ = env
    _go(env, Runner(conf, v6=(V6,)))
    assert set(tls.read_cert(L.SECRETS).ips) == {V4, V6}


def test_no_address_yet_keeps_hostname_only_cert(env):
    L, conf, _ = env
    assert _go(env, Runner(conf, v4=())) == "issued"
    info = tls.read_cert(L.SECRETS)
    assert info.ips == () and "ahf" in info.dns
    # a later lease changes it
    assert _go(env, Runner(conf)) == "issued"
    assert V4 in tls.read_cert(L.SECRETS).ips


def test_nginx_not_running_starts_it(env):
    _L, conf, _ = env
    rn = Runner(conf, running=False)
    assert _go(env, rn) == "issued"
    assert ["rc-service", "nginx", "start"] in rn.calls
    assert ["nginx", "-s", "reload"] not in rn.calls


def test_chown_failure_is_a_problem_and_no_nginx_call(env):
    L, conf, _ = env
    rn = Runner(conf)

    def boom(p):
        raise LookupError("no such user")

    with pytest.raises(readdress.ReaddressProblem, match="autohotfix"):
        readdress.run(L, rn, HOST, conf_path=conf, chown=boom)
    assert not any(c[0] == "nginx" for c in rn.calls)


def test_board_user_named_once():
    assert readdress.BOARD_USER == "autohotfix"
    assert readdress.NGINX_CONF == Path("/etc/nginx/http.d/autohotfix.conf")


def _stamp(L):
    return json.loads((L.STATUS_DIR / "readdress.json").read_text())


def test_success_writes_stamp_with_fingerprint(env):
    L, conf, _ = env
    _go(env, Runner(conf))
    st = _stamp(L)
    assert st["fingerprint"] == tls.read_cert(L.SECRETS).fingerprint and st["at"]
    assert ((L.STATUS_DIR / "readdress.json").stat().st_mode & 0o777) == 0o644


def test_nginx_t_failure_is_retried_without_reissue(env):
    L, conf, _ = env
    with pytest.raises(readdress.ReaddressProblem):
        _go(env, Runner(conf, nginx_t_rc=1))
    assert not (L.STATUS_DIR / "readdress.json").exists()
    fp = tls.read_cert(L.SECRETS).fingerprint
    rn = Runner(conf)
    assert _go(env, rn) == "repaired"
    assert ["nginx", "-t"] in rn.calls and ["nginx", "-s", "reload"] in rn.calls
    assert not any(c[0] == "openssl" for c in rn.calls)
    assert tls.read_cert(L.SECRETS).fingerprint == fp
    assert _stamp(L)["fingerprint"] == fp
    assert _go(env, Runner(conf)) == "unchanged"


class _ReloadFails(Runner):
    def run(self, argv, *a, **k):
        r = super().run(argv, *a, **k)
        if argv in (["nginx", "-s", "reload"], ["rc-service", "nginx", "start"]):
            return Result(1, b"", b"nginx: cannot signal\n")
        return r


@pytest.mark.parametrize("running", [True, False])
def test_reload_or_start_failure_is_retried(env, running):
    L, conf, _ = env
    with pytest.raises(readdress.ReaddressProblem, match="did not reload"):
        _go(env, _ReloadFails(conf, running=running))
    assert not (L.STATUS_DIR / "readdress.json").exists()
    rn = Runner(conf, running=running)
    assert _go(env, rn) == "repaired"
    assert ["nginx", "-t"] in rn.calls
    assert (["nginx", "-s", "reload"] if running else ["rc-service", "nginx", "start"]) in rn.calls
    assert not any(c[0] == "openssl" for c in rn.calls)


def test_chown_failure_is_retried(env):
    L, conf, chowned = env

    def boom(p):
        raise LookupError("no such user")

    with pytest.raises(readdress.ReaddressProblem):
        readdress.run(L, Runner(conf), HOST, conf_path=conf, chown=boom)
    rn = Runner(conf)
    assert _go(env, rn) == "repaired"
    assert {p.name for p in chowned} == {tls.KEY_NAME, tls.CRT_NAME}
    assert ["nginx", "-t"] in rn.calls and ["nginx", "-s", "reload"] in rn.calls


def test_edited_conf_is_repaired(env):
    _L, conf, _ = env
    _go(env, Runner(conf))
    good = conf.read_bytes()
    conf.write_bytes(b"# drifted\n")
    rn = Runner(conf)
    assert _go(env, rn) == "repaired"
    assert conf.read_bytes() == good
    assert not any(c[0] == "openssl" for c in rn.calls)


def test_stale_stamp_is_repaired(env):
    L, conf, _ = env
    _go(env, Runner(conf))
    (L.STATUS_DIR / "readdress.json").write_text('{"fingerprint": "SHA256:00", "at": "x"}')
    assert _go(env, Runner(conf)) == "repaired"


def test_second_run_waits_then_refuses_while_lock_held(env):
    L, conf, _ = env
    L.RUN_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(L.RUN_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        rn = Runner(conf)
        with pytest.raises(readdress.ReaddressProblem, match="another address change is running"):
            readdress.run(L, rn, HOST, conf_path=conf, chown=lambda p: None, lock_timeout_s=0.3)
        assert rn.calls == []
    finally:
        os.close(fd)
    assert _go(env, Runner(conf)) == "issued"  # lock released: runs normally


def test_main_exit_codes(env, capsys):
    L, conf, _ = env
    assert readdress.main(L, Runner(conf), HOST, conf_path=conf, chown=lambda p: None) == 0
    assert capsys.readouterr().out.strip() == "issued"
    assert readdress.main(L, Runner(conf), HOST, conf_path=conf, chown=lambda p: None) == 0
    assert capsys.readouterr().out.strip() == "unchanged"
    conf.write_bytes(b"x")
    bad = Runner(conf, nginx_t_rc=1)
    assert readdress.main(L, bad, HOST, conf_path=conf, chown=lambda p: None) == 2
    assert "nginx -t failed" in capsys.readouterr().err


# ------------------------------------------------ the data-disk guard (R22)


@pytest.fixture(autouse=True)
def _unguarded(request, monkeypatch):
    """The older tests run on a plain tmp dir: they pass require_marker=False like firstboot."""
    if request.node.name.startswith("test_guard"):
        return
    real = readdress.run

    def run(*a, **kw):
        kw.setdefault("require_marker", False)
        return real(*a, **kw)

    monkeypatch.setattr(readdress, "run", run)


def _tree(L):
    return sorted(str(p) for p in L.DATA.parent.parent.rglob("*")) if L.DATA.exists() else []


@pytest.mark.parametrize("mounted,marker", [(False, False), (False, True), (True, False)])
def test_guard_refuses_unless_mounted_and_marked(env, mounted, marker, capsys, tmp_path):
    L, conf, chowned = env
    if marker:
        L.MARKER.parent.mkdir(parents=True, exist_ok=True)
        L.MARKER.write_text("autohotfix-data v1 x\n")
    before = sorted(str(p) for p in tmp_path.rglob("*"))
    rn = Runner(conf)
    rc = readdress.main(
        L, rn, HOST, conf_path=conf, chown=chowned.append, ismount=lambda p: mounted
    )
    out = capsys.readouterr()
    assert rc == 0 and out.err == ""
    assert len(out.out.strip().splitlines()) == 1 and "not ready" in out.out
    assert rn.calls == [] and chowned == []
    assert sorted(str(p) for p in tmp_path.rglob("*")) == before  # no mkdir, no lock file


def test_guard_passes_when_mounted_and_marked(env):
    L, conf, chowned = env
    L.MARKER.parent.mkdir(parents=True, exist_ok=True)
    L.MARKER.write_text("autohotfix-data v1 x\n")
    got = readdress.run(L, Runner(conf), HOST, conf_path=conf, chown=chowned.append,
                        ismount=lambda p: True)  # fmt: skip
    assert got == "issued"


# ------------------------------------------------ first boot runs before nginx (R21b)


def test_start_nginx_false_leaves_a_stopped_nginx_stopped_and_writes_no_stamp(env):
    L, conf, _ = env
    rn = Runner(conf, running=False)
    got = readdress.run(L, rn, HOST, conf_path=conf, chown=lambda p: None, start_nginx=False)
    assert got == readdress.PENDING
    assert ["nginx", "-t"] in rn.calls  # the new config was still checked
    assert ["rc-service", "nginx", "start"] not in rn.calls
    assert ["nginx", "-s", "reload"] not in rn.calls
    assert not (L.STATUS_DIR / readdress.STAMP_NAME).exists()
    # the next run (a lease, the console) finishes it: reload/start and the stamp
    rn2 = Runner(conf, running=True)
    assert _go(env, rn2) == "repaired"
    assert ["nginx", "-s", "reload"] in rn2.calls
    assert (L.STATUS_DIR / readdress.STAMP_NAME).exists()


def test_start_nginx_false_still_reloads_a_running_nginx_and_stamps(env):
    L, conf, _ = env
    rn = Runner(conf, running=True)
    got = readdress.run(L, rn, HOST, conf_path=conf, chown=lambda p: None, start_nginx=False)
    assert got == "issued" and ["nginx", "-s", "reload"] in rn.calls
    assert (L.STATUS_DIR / readdress.STAMP_NAME).exists()


def test_nginx_pid_dir_is_made_before_nginx_t(env):
    """T15 boot: first boot runs before nginx's service, which is what makes /run/nginx; without
    it `nginx -t` fails on the pid file, and nothing on the appliance ever comes up."""
    L, conf, _ = env
    assert not L.NGINX_RUN.exists()
    rn = Runner(conf)
    rn.run_dir = L.NGINX_RUN
    assert _go(env, rn) == "issued"
    assert rn.run_dir_at_test is True
    assert (L.NGINX_RUN.stat().st_mode & 0o777) == 0o755


def test_nginx_t_reason_is_the_error_line_not_syntax_ok(env):
    """nginx -t prints "syntax is ok" first even when the test fails (T15 boot)."""
    _L, conf, _ = env
    rn = Runner(conf)
    rn.t_err = (
        b"nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n"
        b'nginx: [emerg] open() "/run/nginx/nginx.pid" failed (2: No such file or directory)\n'
        b"nginx: configuration file /etc/nginx/nginx.conf test failed\n"
    )
    with pytest.raises(readdress.ReaddressProblem) as ei:
        _go(env, rn)
    assert ei.value.reason == (
        'nginx -t failed: nginx: [emerg] open() "/run/nginx/nginx.pid" failed '
        "(2: No such file or directory)"
    )


@pytest.mark.parametrize(
    "out, want",
    [
        (b"a\nnginx: [alert] x\n", "nginx: [alert] x"),
        (b"ok line\nnginx: [crit] y\nnginx: [emerg] z\n", "nginx: [crit] y"),
        (b"\n  only this  \n", "only this"),
        (b"", "no output"),
    ],
)
def test_nginx_error_line(out, want):
    assert readdress.nginx_error_line(out) == want


# ------------------------------------------------- final review I1: root never follows a symlink


def _nobody_group():
    import grp
    import pwd

    return grp.getgrgid(pwd.getpwnam("nobody").pw_gid).gr_name


def _victim(tmp_path, name="victim"):
    v = tmp_path / name
    v.write_text("root-owned target\n")
    st = v.stat()
    return v, (st.st_uid, st.st_gid)


@pytest.mark.parametrize("which", [tls.KEY_NAME, tls.CRT_NAME])
def test_symlinked_tls_file_is_never_chowned(env, tmp_path, which):
    """A compromised board process owns secrets/: it can swap the key or the certificate for a
    symlink to a root file. With the stamp gone the run chowns the pair; it must refuse instead."""
    L, conf, chowned = env
    _go(env, Runner(conf))
    chowned.clear()
    real = L.SECRETS / which
    keep = tmp_path / f"keep-{which}"
    os.rename(real, keep)
    victim, owner = _victim(tmp_path)
    if which == tls.CRT_NAME:
        victim.write_bytes(keep.read_bytes())  # still a valid certificate for the wanted names
    os.symlink(victim, real)
    (L.STATUS_DIR / "readdress.json").unlink()
    rn = Runner(conf)
    with pytest.raises(readdress.ReaddressProblem, match="not a regular file"):
        readdress.run(L, rn, HOST, conf_path=conf, chown=chowned.append)
    assert chowned == []
    assert real.is_symlink()
    assert (victim.stat().st_uid, victim.stat().st_gid) == owner
    assert not any(c[0] == "nginx" for c in rn.calls)
    assert not (L.STATUS_DIR / "readdress.json").exists()


def test_hardlinked_tls_file_is_refused(env, tmp_path):
    L, conf, chowned = env
    _go(env, Runner(conf))
    chowned.clear()
    os.link(L.SECRETS / tls.KEY_NAME, tmp_path / "second-name")
    (L.STATUS_DIR / "readdress.json").unlink()
    with pytest.raises(readdress.ReaddressProblem, match="more than one name"):
        _go(env, Runner(conf))
    assert chowned == []


@pytest.mark.skipif(os.geteuid() != 0, reason="chown needs root")
def test_chown_board_never_follows_a_symlink(tmp_path):
    victim, owner = _victim(tmp_path)
    link = tmp_path / "board-tls.key"
    os.symlink(victim, link)
    with pytest.raises(readdress.ReaddressProblem, match="not a regular file"):
        readdress._chown_board(link, user="nobody", group=_nobody_group())
    assert (victim.stat().st_uid, victim.stat().st_gid) == owner
    assert os.lstat(link).st_uid == 0  # the link itself is not handed over either


@pytest.mark.skipif(os.geteuid() != 0, reason="chown needs root")
def test_chown_board_hands_over_a_regular_file(tmp_path):
    import pwd

    f = tmp_path / "board-tls.crt"
    f.write_text("x")
    readdress._chown_board(f, user="nobody", group=_nobody_group())
    nobody = pwd.getpwnam("nobody")
    assert f.stat().st_uid == nobody.pw_uid


@pytest.mark.skipif(os.geteuid() != 0, reason="chown needs root")
def test_run_with_real_chown_refuses_a_symlinked_key(env, tmp_path):
    import functools

    L, conf, _ = env
    readdress.run(L, Runner(conf), HOST, conf_path=conf, chown=lambda p: None)
    victim, owner = _victim(tmp_path)
    (L.SECRETS / tls.KEY_NAME).unlink()
    os.symlink(victim, L.SECRETS / tls.KEY_NAME)
    (L.STATUS_DIR / "readdress.json").unlink()
    chown = functools.partial(readdress._chown_board, user="nobody", group=_nobody_group())
    with pytest.raises(readdress.ReaddressProblem, match="not a regular file"):
        readdress.run(L, Runner(conf), HOST, conf_path=conf, chown=chown)
    assert (victim.stat().st_uid, victim.stat().st_gid) == owner


def test_stamp_write_ignores_a_planted_symlink_at_the_old_temp_name(env, tmp_path):
    """The stamp's temp file lives in the board-owned STATUS_DIR: its name is random and it is
    created O_EXCL|O_NOFOLLOW, so nothing planted there can redirect root's write."""
    L, conf, _ = env
    L.STATUS_DIR.mkdir(parents=True, exist_ok=True)
    victim, _owner = _victim(tmp_path)
    before = victim.read_bytes()
    planted = L.STATUS_DIR / f".readdress.json.new-{os.getpid()}"
    os.symlink(victim, planted)
    assert _go(env, Runner(conf)) == "issued"
    assert victim.read_bytes() == before
    assert _stamp(L)["fingerprint"] == tls.read_cert(L.SECRETS).fingerprint


def test_stamp_read_does_not_follow_a_symlink(env, tmp_path):
    L, conf, _ = env
    _go(env, Runner(conf))
    st = L.STATUS_DIR / "readdress.json"
    good = tmp_path / "good-stamp"
    good.write_bytes(st.read_bytes())
    st.unlink()
    os.symlink(good, st)
    # a symlinked stamp is no stamp: the run redoes the nginx side and writes a real file
    assert _go(env, Runner(conf)) == "repaired"
    assert not st.is_symlink()
