# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Re-issuing the certificate when the address changes (decision 0078 r6)."""

from __future__ import annotations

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
    assert "nginx -s reload" not in " ".join(
        rn.verbs()
    ) and "rc-service nginx start" not in " ".join(" ".join(c) for c in rn.calls)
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
