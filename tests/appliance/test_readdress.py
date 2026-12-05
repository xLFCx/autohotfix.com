# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Re-issuing the certificate when the address changes (decision 0078 r6). The pair and the stamp
are root's (r4 amended 2026-12-05, launch review B4 / r9 C1): nothing is handed to the board."""

from __future__ import annotations

import fcntl
import json
import os
import stat
import threading
from pathlib import Path

import pytest

from autohotfix.appliance import layout, readdress, rootio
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


MARKER = "autohotfix-data v2 st_" + "a" * 32 + "\n"


@pytest.fixture
def env(tmp_path):
    L = layout.under(tmp_path)
    for d in (L.TLS_DIR, L.ROOT_STATUS):
        d.mkdir(parents=True, mode=0o750)
    conf = tmp_path / "etc/nginx/http.d/autohotfix.conf"
    conf.parent.mkdir(parents=True)
    return L, conf, None


def _go(env, rn, host=HOST):
    L, conf, _ = env
    return readdress.run(L, rn, host, conf_path=conf)


def _mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


def test_new_lease_reissues_and_reloads(env):
    L, conf, _ = env
    rn = Runner(conf)
    assert _go(env, rn) == "issued"
    v = rn.verbs()
    assert v.index("openssl req -x509") < v.index("nginx -t") < v.index("nginx -s reload")
    info = tls.read_cert(L.TLS_DIR)
    assert V4 in info.ips and set(info.dns) == {"ahf", "ahf.local"}
    # root's: the key root-only, the certificate readable by the board's group, nothing handed over
    key, crt = L.TLS_DIR / tls.KEY_NAME, L.TLS_DIR / tls.CRT_NAME
    assert _mode(key) == 0o600 and _mode(crt) == 0o640
    assert os.lstat(key).st_uid == os.geteuid() == os.lstat(crt).st_uid
    assert sorted(p.name for p in L.TLS_DIR.iterdir()) == [tls.CRT_NAME, tls.KEY_NAME]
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
    assert tls.read_cert(L.TLS_DIR).ips == ("192.0.2.77",)
    assert any(p.name.startswith(tls.KEY_NAME + ".bak.") for p in L.TLS_DIR.iterdir())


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
    assert set(tls.read_cert(L.TLS_DIR).ips) == {V4, V6}


def test_late_or_missing_v6_alone_keeps_the_certificate(env):
    """0078 r3 (amended 2026-12-05): SLAAC can finish before or after the boot's lease, so an IPv6
    difference alone never re-issues; the fingerprint survives a reboot. Seen on a lab VM: three
    boots, three certificates, as IPv6 arrived after, before, after the lease."""
    L, conf, _ = env
    assert _go(env, Runner(conf, v6=(V6,))) == "issued"
    fp = tls.read_cert(L.TLS_DIR).fingerprint
    assert _go(env, Runner(conf)) == "unchanged"  # this boot's lease came before SLAAC
    assert _go(env, Runner(conf, v6=(V6,))) == "unchanged"
    assert _go(env, Runner(conf, v6=("2001:db8::99",))) == "unchanged"  # a new prefix: same
    assert tls.read_cert(L.TLS_DIR).fingerprint == fp


def test_v4_change_reissues_with_the_v6_of_that_moment(env):
    L, conf, _ = env
    _go(env, Runner(conf))  # issued before SLAAC: IPv4 only
    assert _go(env, Runner(conf, v6=(V6,))) == "unchanged"
    assert _go(env, Runner(conf, v4=("192.0.2.77",), v6=(V6,))) == "issued"
    assert set(tls.read_cert(L.TLS_DIR).ips) == {"192.0.2.77", V6}


def test_no_address_yet_keeps_hostname_only_cert(env):
    L, conf, _ = env
    assert _go(env, Runner(conf, v4=())) == "issued"
    info = tls.read_cert(L.TLS_DIR)
    assert info.ips == () and "ahf" in info.dns
    # a later lease changes it
    assert _go(env, Runner(conf)) == "issued"
    assert V4 in tls.read_cert(L.TLS_DIR).ips


def test_nginx_not_running_starts_it(env):
    _L, conf, _ = env
    rn = Runner(conf, running=False)
    assert _go(env, rn) == "issued"
    assert ["rc-service", "nginx", "start"] in rn.calls
    assert ["nginx", "-s", "reload"] not in rn.calls


def _no_group(monkeypatch):
    def boom(group):
        raise KeyError(f"getgrnam(): name not found: '{group}'")

    monkeypatch.setattr(rootio, "gid_of", boom)


def test_group_lookup_failure_is_a_problem_and_no_nginx_call(env, monkeypatch):
    L, conf, _ = env
    rn = Runner(conf)
    _no_group(monkeypatch)
    with pytest.raises(readdress.ReaddressProblem, match="autohotfix"):
        readdress.run(L, rn, HOST, conf_path=conf)
    assert not any(c[0] == "nginx" for c in rn.calls)


def test_board_user_named_once():
    assert readdress.BOARD_USER == "autohotfix"
    assert readdress.NGINX_CONF == Path("/etc/nginx/http.d/autohotfix.conf")


def _stamp(L):
    return json.loads((L.ROOT_STATUS / "readdress.json").read_text())


def test_success_writes_stamp_with_fingerprint(env):
    L, conf, _ = env
    _go(env, Runner(conf))
    st = _stamp(L)
    assert st["fingerprint"] == tls.read_cert(L.TLS_DIR).fingerprint and st["at"]
    assert ((L.ROOT_STATUS / "readdress.json").stat().st_mode & 0o777) == 0o640


def test_nginx_t_failure_is_retried_without_reissue(env):
    L, conf, _ = env
    with pytest.raises(readdress.ReaddressProblem):
        _go(env, Runner(conf, nginx_t_rc=1))
    assert not (L.ROOT_STATUS / "readdress.json").exists()
    fp = tls.read_cert(L.TLS_DIR).fingerprint
    rn = Runner(conf)
    assert _go(env, rn) == "repaired"
    assert ["nginx", "-t"] in rn.calls and ["nginx", "-s", "reload"] in rn.calls
    assert not any(c[0] == "openssl" for c in rn.calls)
    assert tls.read_cert(L.TLS_DIR).fingerprint == fp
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
    assert not (L.ROOT_STATUS / "readdress.json").exists()
    rn = Runner(conf, running=running)
    assert _go(env, rn) == "repaired"
    assert ["nginx", "-t"] in rn.calls
    assert (["nginx", "-s", "reload"] if running else ["rc-service", "nginx", "start"]) in rn.calls
    assert not any(c[0] == "openssl" for c in rn.calls)


def test_group_lookup_failure_is_retried(env, monkeypatch):
    L, conf, _ = env
    with monkeypatch.context() as m:
        _no_group(m)
        with pytest.raises(readdress.ReaddressProblem):
            readdress.run(L, Runner(conf), HOST, conf_path=conf)
    rn = Runner(conf)
    assert _go(env, rn) == "repaired"
    assert _mode(L.TLS_DIR / tls.CRT_NAME) == 0o640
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
    (L.ROOT_STATUS / "readdress.json").write_text('{"fingerprint": "SHA256:00", "at": "x"}')
    assert _go(env, Runner(conf)) == "repaired"


def test_second_run_waits_then_refuses_while_lock_held(env):
    L, conf, _ = env
    L.RUN_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(L.RUN_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        rn = Runner(conf)
        with pytest.raises(readdress.ReaddressProblem, match="another address change is running"):
            readdress.run(L, rn, HOST, conf_path=conf, lock_timeout_s=0.3)
        assert rn.calls == []
    finally:
        os.close(fd)
    assert _go(env, Runner(conf)) == "issued"  # lock released: runs normally


def test_main_exit_codes(env, capsys):
    L, conf, _ = env
    assert readdress.main(L, Runner(conf), HOST, conf_path=conf) == 0
    assert capsys.readouterr().out.strip() == "issued"
    assert readdress.main(L, Runner(conf), HOST, conf_path=conf) == 0
    assert capsys.readouterr().out.strip() == "unchanged"
    conf.write_bytes(b"x")
    bad = Runner(conf, nginx_t_rc=1)
    assert readdress.main(L, bad, HOST, conf_path=conf) == 2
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
    L, conf, _ = env
    if marker:
        L.MARKER.parent.mkdir(parents=True, exist_ok=True)
        L.MARKER.write_text(MARKER)
    before = sorted(str(p) for p in tmp_path.rglob("*"))
    rn = Runner(conf)
    rc = readdress.main(L, rn, HOST, conf_path=conf, ismount=lambda p: mounted)
    out = capsys.readouterr()
    assert rc == 0 and out.err == ""
    assert len(out.out.strip().splitlines()) == 1 and "not ready" in out.out
    assert rn.calls == []
    assert sorted(str(p) for p in tmp_path.rglob("*")) == before  # no mkdir, no lock file


def test_guard_passes_when_mounted_and_marked(env):
    L, conf, _ = env
    L.MARKER.parent.mkdir(parents=True, exist_ok=True)
    L.MARKER.write_text(MARKER)
    got = readdress.run(L, Runner(conf), HOST, conf_path=conf, ismount=lambda p: True)
    assert got == "issued"


def test_guard_refuses_a_0_1_0_disk(env, capsys, tmp_path):
    """Ruling P1: a v1 marker (the 0.1.0 layout) never gets a certificate."""
    L, conf, _ = env
    L.MARKER.write_text("autohotfix-data v1 st_" + "a" * 32 + "\n")
    before = sorted(str(p) for p in tmp_path.rglob("*"))
    rn = Runner(conf)
    assert readdress.run(L, rn, HOST, conf_path=conf, ismount=lambda p: True) == readdress.NOT_READY
    assert rn.calls == [] and sorted(str(p) for p in tmp_path.rglob("*")) == before


# ------------------------------------------------ first boot runs before nginx (R21b)


def test_start_nginx_false_leaves_a_stopped_nginx_stopped_and_writes_no_stamp(env):
    L, conf, _ = env
    rn = Runner(conf, running=False)
    got = readdress.run(L, rn, HOST, conf_path=conf, start_nginx=False)
    assert got == readdress.PENDING
    assert ["nginx", "-t"] in rn.calls  # the new config was still checked
    assert ["rc-service", "nginx", "start"] not in rn.calls
    assert ["nginx", "-s", "reload"] not in rn.calls
    assert not (L.ROOT_STATUS / readdress.STAMP_NAME).exists()
    # the next run (a lease, the console) finishes it: reload/start and the stamp
    rn2 = Runner(conf, running=True)
    assert _go(env, rn2) == "repaired"
    assert ["nginx", "-s", "reload"] in rn2.calls
    assert (L.ROOT_STATUS / readdress.STAMP_NAME).exists()


def test_start_nginx_false_still_reloads_a_running_nginx_and_stamps(env):
    L, conf, _ = env
    rn = Runner(conf, running=True)
    got = readdress.run(L, rn, HOST, conf_path=conf, start_nginx=False)
    assert got == "issued" and ["nginx", "-s", "reload"] in rn.calls
    assert (L.ROOT_STATUS / readdress.STAMP_NAME).exists()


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


# ------------------------- r9 C1 / I1: root never follows a link, never blocks, gives nothing away


def _victim(tmp_path, name="victim"):
    v = tmp_path / name
    v.write_text("root-owned target\n")
    st = v.stat()
    return v, (st.st_uid, st.st_gid, st.st_mode)


def _same(v, owner):
    st = v.stat()
    return (st.st_uid, st.st_gid, st.st_mode) == owner


def _bounded(fn, limit=5.0):
    box: dict = {}

    def go():
        try:
            box["v"] = fn()
        except BaseException as e:  # noqa: BLE001 - handed back to the test
            box["e"] = e

    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(limit)
    assert not t.is_alive(), f"still blocked after {limit} s"
    if "e" in box:
        raise box["e"]
    return box["v"]


@pytest.mark.parametrize("which", ["TLS_DIR", "ROOT_STATUS"])
def test_symlinked_root_dir_is_refused_and_nothing_is_written_through_it(env, tmp_path, which):
    """r9 C1 PoC (board renamed secrets/ and put a symlink to /etc/udhcpc/post-renew there):
    root's directories are opened O_NOFOLLOW; a link stops the run before anything is written."""
    L, conf, _ = env
    sink = tmp_path / "etc/udhcpc/post-renew"  # stands for a root-owned exec dir
    sink.mkdir(parents=True)
    d = getattr(L, which)
    d.rmdir()
    os.symlink(sink, d)
    rn = Runner(conf)
    with pytest.raises(readdress.ReaddressProblem, match="did not run"):
        _go(env, rn)
    assert list(sink.iterdir()) == []
    assert rn.calls == [] and not conf.exists()


def test_root_dir_owned_by_someone_else_is_refused(env, tmp_path):
    if os.geteuid() != 0:
        pytest.skip("chown needs root")
    L, conf, _ = env
    os.chown(L.TLS_DIR, 901, 901)
    with pytest.raises(readdress.ReaddressProblem, match="did not run: .*owned by"):
        _go(env, Runner(conf))
    assert list(L.TLS_DIR.iterdir()) == []


@pytest.mark.parametrize("which", [tls.KEY_NAME, tls.CRT_NAME])
def test_symlinked_tls_file_is_refused(env, tmp_path, which):
    L, conf, _ = env
    _go(env, Runner(conf))
    real = L.TLS_DIR / which
    keep = tmp_path / f"keep-{which}"
    os.rename(real, keep)
    victim, owner = _victim(tmp_path)
    if which == tls.CRT_NAME:
        victim.write_bytes(keep.read_bytes())  # still a valid certificate for the wanted names
    os.symlink(victim, real)
    (L.ROOT_STATUS / "readdress.json").unlink()
    rn = Runner(conf)
    with pytest.raises(readdress.ReaddressProblem, match="not a regular file|cannot open"):
        _go(env, rn)
    assert real.is_symlink() and _same(victim, owner)
    assert not any(c[0] == "nginx" for c in rn.calls)
    assert not (L.ROOT_STATUS / "readdress.json").exists()


@pytest.mark.parametrize("which", [tls.KEY_NAME, tls.CRT_NAME])
def test_hardlinked_tls_file_is_reissued_never_touched(env, tmp_path, which):
    """p26 review M2: a file of the pair with a second name (a hard link the board made, were
    protected_hardlinks off) is not refused forever: the pair is re-issued under new inodes, and
    the linked inode is never chowned or chmodded."""
    L, conf, _ = env
    _go(env, Runner(conf))
    other = tmp_path / "second-name"
    os.link(L.TLS_DIR / which, other)
    before = os.stat(other)
    old_fp = tls.read_cert(L.TLS_DIR).fingerprint
    rn = Runner(conf)
    assert _go(env, rn) == "issued"
    for name in (tls.KEY_NAME, tls.CRT_NAME):
        st = os.lstat(L.TLS_DIR / name)
        assert st.st_nlink == 1 and st.st_ino != before.st_ino
    after = os.stat(other)
    assert (after.st_uid, after.st_gid, after.st_mode) == (
        before.st_uid,
        before.st_gid,
        before.st_mode,
    ) or after.st_mode & 0o077 == 0  # tls.init may only narrow the old pair to 0600 (its .bak)
    assert tls.read_cert(L.TLS_DIR).fingerprint != old_fp
    assert _stamp(L)["fingerprint"] == tls.read_cert(L.TLS_DIR).fingerprint
    assert ["nginx", "-s", "reload"] in rn.calls


def test_fifo_certificate_does_not_hang(env):
    """r9 I1: a FIFO certificate hung readdress under its lock."""
    L, conf, _ = env
    os.mkfifo(L.TLS_DIR / tls.CRT_NAME)
    with pytest.raises(readdress.ReaddressProblem):
        _bounded(lambda: _go(env, Runner(conf)))


def test_fifo_or_oversize_stamp_is_no_stamp_and_never_hangs(env):
    L, conf, _ = env
    _go(env, Runner(conf))
    st = L.ROOT_STATUS / "readdress.json"
    st.unlink()
    os.mkfifo(st)
    assert _bounded(lambda: _go(env, Runner(conf))) == "repaired"
    assert stat.S_ISREG(os.lstat(st).st_mode)
    st.write_bytes(b" " * (rootio.CAP + 1))
    assert _bounded(lambda: _go(env, Runner(conf))) == "repaired"


def test_root_never_hands_the_pair_or_the_stamp_to_the_board(env, monkeypatch):
    """Invariant: nothing in the readdress/TLS path is chowned to the board USER; only the
    certificate and the stamp get the board's GROUP (0640)."""
    _L, conf, _ = env
    calls: list[tuple] = []
    monkeypatch.setattr(rootio, "gid_of", lambda g: 4242 if g == "autohotfix" else os.getegid())
    monkeypatch.setattr(rootio, "uid_of", lambda u: 4242)
    seen: list[tuple] = []
    real_w = rootio.write_at

    def write_at(fd, name, data, mode, **kw):
        seen.append((name, mode, kw.get("uid", -1), kw.get("gid", -1)))
        kw["gid"] = -1  # the test may not own gid 4242
        return real_w(fd, name, data, mode, **kw)

    monkeypatch.setattr(rootio, "write_at", write_at)
    monkeypatch.setattr(os, "fchown", lambda fd, u, g: calls.append((u, g)))  # recorded only
    assert _go(env, Runner(conf)) == "issued"
    assert calls == [(os.geteuid(), os.getegid()), (os.geteuid(), 4242)]  # key, certificate
    assert seen == [("readdress.json", 0o640, -1, 4242)]


def test_stamp_write_ignores_a_planted_symlink_at_a_temp_name(env, tmp_path):
    """The stamp's temp name is random and created O_EXCL|O_NOFOLLOW."""
    L, conf, _ = env
    victim, owner = _victim(tmp_path)
    before = victim.read_bytes()
    os.symlink(victim, L.ROOT_STATUS / f".readdress.json.new-{os.getpid()}")
    assert _go(env, Runner(conf)) == "issued"
    assert victim.read_bytes() == before and _same(victim, owner)
    assert _stamp(L)["fingerprint"] == tls.read_cert(L.TLS_DIR).fingerprint


def test_stamp_read_does_not_follow_a_symlink(env, tmp_path):
    L, conf, _ = env
    _go(env, Runner(conf))
    st = L.ROOT_STATUS / "readdress.json"
    good = tmp_path / "good-stamp"
    good.write_bytes(st.read_bytes())
    st.unlink()
    os.symlink(good, st)
    # a symlinked stamp is no stamp: the run redoes the nginx side and writes a real file
    assert _go(env, Runner(conf)) == "repaired"
    assert not st.is_symlink()


def test_issue_and_reissue_work_with_an_unusable_shared_tempdir(env, tmp_path, monkeypatch):
    """p26 review round 2 m1: root never decodes in the shared temp dir, not even when tls.init
    verifies the certificate it just made."""
    L, conf, _ = env
    monkeypatch.setattr(tls.tempfile, "tempdir", str(tmp_path / "no-such-tmp"))
    assert _go(env, Runner(conf)) == "issued"
    assert _go(env, Runner(conf), host="other") == "issued"
    assert set(tls.read_cert(L.TLS_DIR, strict=True).dns) == {"other", "other.local"}


def _baks(L, base):
    return sorted(p.name for p in L.TLS_DIR.iterdir() if p.name.startswith(base + ".bak."))


def _seed_old_baks(L, tmp_path):
    """Four old pairs, plus a symlink and a directory that only look like old backups."""
    for stamp in ("20250101T000000Z", "20250201T000000Z", "20250301T000000Z", "20250401T000000Z"):
        for base in (tls.KEY_NAME, tls.CRT_NAME):
            p = L.TLS_DIR / f"{base}.bak.{stamp}"
            p.write_bytes(b"old")
            os.chmod(p, 0o600)
    outside = tmp_path / "outside"
    outside.write_bytes(b"keep me")
    (L.TLS_DIR / f"{tls.KEY_NAME}.bak.20240101T000000Z").symlink_to(outside)
    (L.TLS_DIR / f"{tls.CRT_NAME}.bak.20240101T000000Z").mkdir()
    return outside


def test_reissue_prunes_old_backups_to_the_newest_two(env, tmp_path):
    """p27 G5 D: after a successful re-issue only the newest 2 `*.bak.<stamp>` of each file stay
    (the one just made and the one before); a link or a directory with a backup's name is never
    followed or removed."""
    L, conf, _ = env
    assert _go(env, Runner(conf)) == "issued"
    outside = _seed_old_baks(L, tmp_path)
    assert _go(env, Runner(conf, v4=("192.0.2.77",))) == "issued"
    for base in (tls.KEY_NAME, tls.CRT_NAME):
        regular = [n for n in _baks(L, base) if (L.TLS_DIR / n).is_file()
                   and not (L.TLS_DIR / n).is_symlink()]  # fmt: skip
        assert len(regular) == 2 and regular[0].endswith("20250401T000000Z"), regular
        assert regular[1] > regular[0]  # the one this re-issue made
    assert (L.TLS_DIR / f"{tls.KEY_NAME}.bak.20240101T000000Z").is_symlink()
    assert (L.TLS_DIR / f"{tls.CRT_NAME}.bak.20240101T000000Z").is_dir()
    assert outside.read_bytes() == b"keep me"
    assert tls.read_cert(L.TLS_DIR).ips == ("192.0.2.77",)


def test_failed_reissue_prunes_nothing(env, tmp_path):
    """A re-issue whose nginx -t fails is not successful: every old backup stays."""
    L, conf, _ = env
    assert _go(env, Runner(conf)) == "issued"
    _seed_old_baks(L, tmp_path)
    before = {b: _baks(L, b) for b in (tls.KEY_NAME, tls.CRT_NAME)}
    with pytest.raises(readdress.ReaddressProblem):
        _go(env, Runner(conf, v4=("192.0.2.77",), nginx_t_rc=1))
    for base, names in before.items():
        assert set(names) <= set(_baks(L, base))
