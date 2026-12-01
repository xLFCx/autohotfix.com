# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Pinned Proxmox probe (decision 0074 r2, r4, r6)."""

import hashlib
import json
import threading

import pytest

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.pve_probe import ProbeFailed, probe

SENTINEL = "SENTINEL-s3cret-9f"
DER = b"der-bytes"
CONN = HypervisorConn(
    "hv1",
    "proxmox",
    "https://192.0.2.10:8006",
    "root@pam!ahf",
    None,
    None,
    None,
    hashlib.sha256(DER).digest(),
)


def ok(data):
    return 200, {}, json.dumps({"data": data}).encode()


class FakeConn:
    def __init__(self, der, script, log):
        self.der, self.script, self.log = der, script, log

    def peer_der(self):
        return self.der

    def request(self, method, path, headers, body):
        self.log.append((path, headers))
        r = self.script.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    def close(self):
        pass


class FakeConnect:
    def __init__(self, *script, der=DER):
        self.script, self.der, self.log, self.timeouts = list(script), der, [], []

    def __call__(self, host, port, timeout):
        self.timeouts.append(timeout)
        return FakeConn(self.der, self.script, self.log)


def run(fc, secret=SENTINEL, clock=lambda: 0.0, stop=None):
    return probe(CONN, secret, connect=fc, clock=clock, stop=stop or threading.Event())


def nodes(*names):
    return ok([{"node": n} for n in names])


def test_probe_calls_version_nodes_storage_in_order():
    fc = FakeConnect(ok({}), nodes("pve2", "pve1"), ok([]), ok([]))
    run(fc)
    assert [p for p, _ in fc.log] == [
        "/api2/json/version",
        "/api2/json/nodes",
        "/api2/json/nodes/pve1/storage",
        "/api2/json/nodes/pve2/storage",
    ]
    for _, h in fc.log:
        assert h["Authorization"] == f"PVEAPIToken=root@pam!ahf={SENTINEL}"


def test_probe_storage_roles():
    st = [
        {"storage": "z", "type": "zfspool", "content": "images", "active": 1},
        {"storage": "d", "type": "dir", "content": "images,backup", "active": 1, "enabled": 0},
        {"storage": "p", "type": "pbs", "content": "backup", "active": 1},
        {"storage": "x", "type": "pbs", "content": "backup", "active": 0},
    ]
    r = run(FakeConnect(ok({}), nodes("n"), ok(st)))
    z, d, p, x = r.storages
    assert (z.snapshot, z.backup, z.active) == ("yes", False, True)
    assert (d.snapshot, d.backup, d.active) == ("qcow2", True, False)
    assert (p.snapshot, p.backup, p.active) == ("no", True, True)
    assert x.active is False and r.nodes_total == r.nodes_listed == 1


def test_probe_pin_mismatch_sends_no_request():
    fc = FakeConnect(ok({}), der=b"other")
    with pytest.raises(ProbeFailed) as ei:
        run(fc)
    assert ei.value.step == "pin" and fc.log == []
    assert str(ei.value) == "the certificate changed since it was read; read it again"


@pytest.mark.parametrize("status", [401, 403])
def test_probe_401_and_403_are_token_step(status):
    with pytest.raises(ProbeFailed) as ei:
        run(FakeConnect((status, {}, b"no")))
    assert ei.value.step == "token" and str(ei.value) == "the token was refused"


@pytest.mark.parametrize("resp", [(500, {}, b"x"), TimeoutError(), (200, {}, b"<html>")])
def test_probe_other_failure_is_api_step(resp):
    with pytest.raises(ProbeFailed) as ei:
        run(FakeConnect(resp))
    assert ei.value.step == "api"


def test_probe_caps_nodes_at_16():
    names = [f"n{i:02d}" for i in range(17)]
    fc = FakeConnect(ok({}), nodes(*names), *[ok([]) for _ in range(16)])
    r = run(fc)
    assert len(fc.log) == 2 + 16 and (r.nodes_total, r.nodes_listed) == (17, 16)


def test_probe_deadline_checked_before_each_call():
    t = [0.0]
    fc = FakeConnect(ok({}), nodes("n"), ok([]))

    def clock():
        return t[0]

    orig = fc.__call__

    def connect(h, p, to):
        c = orig(h, p, to)
        t[0] = 95.0  # past the limit once the first call is made
        return c

    with pytest.raises(ProbeFailed) as ei:
        probe(CONN, SENTINEL, connect=connect, clock=clock, stop=threading.Event())
    assert ei.value.step == "deadline" and len(fc.log) == 1
    assert str(ei.value).endswith("nothing written")


def test_probe_stop_checked_before_each_call():
    stop = threading.Event()
    fc = FakeConnect(ok({}), nodes("n"), ok([]))
    orig = fc.__call__

    def connect(h, p, to):
        c = orig(h, p, to)
        stop.set()
        return c

    with pytest.raises(ProbeFailed) as ei:
        probe(CONN, SENTINEL, connect=connect, clock=lambda: 0.0, stop=stop)
    assert ei.value.step == "deadline" and len(fc.log) == 1


def test_probe_per_call_timeout():
    t = [0.0]
    fc = FakeConnect(ok({}), nodes("n"), ok([]))

    def connect(h, p, to):
        c = fc(h, p, to)
        t[0] += 70.0
        return c

    with pytest.raises(ProbeFailed):
        probe(CONN, SENTINEL, connect=connect, clock=lambda: t[0], stop=threading.Event())
    assert fc.timeouts == [30, 20]  # version at 90 s left -> 30; nodes at 20 s left -> 20


def test_probe_secret_absent_from_every_exception_text():
    cases = [
        FakeConnect(ok({}), der=b"other"),
        FakeConnect((401, {}, SENTINEL.encode())),
        FakeConnect((500, {}, SENTINEL.encode())),
        FakeConnect(OSError(SENTINEL)),
        FakeConnect((200, {}, SENTINEL.encode())),
    ]
    for fc in cases:
        with pytest.raises(ProbeFailed) as ei:
            run(fc)
        assert SENTINEL not in str(ei.value) and SENTINEL not in repr(ei.value)
        assert ei.value.__cause__ is None and ei.value.__context__ is None
    stop = threading.Event()
    stop.set()
    with pytest.raises(ProbeFailed) as ei:
        run(FakeConnect(), stop=stop)
    assert SENTINEL not in repr(ei.value)
