# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Proxmox API wrapper over a scripted pinned client (decision 0050)."""

import json

import pytest

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.https import CertMismatch
from autohotfix.hypervisor.proxmox_api import PveApi, pve_path, wait_pve_task

SECRET = "s3cr3t-value-xyz"
CONN = HypervisorConn(
    "hv1", "proxmox", "https://pve1.example:8006", "root@pam!ahf", None, None, None, b"\x00" * 32
)


class FakeHttps:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def request(self, method, path, headers, body):
        self.calls.append((method, path, headers, body))
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def ok(data):
    return 200, {}, json.dumps({"data": data}).encode()


def api(*responses):
    h = FakeHttps(*responses)
    return PveApi(CONN, SECRET, h), h


def test_pve_auth_header():
    a, h = api(ok([]))
    a.get(pve_path("version"))
    assert h.calls[0][2]["Authorization"] == f"PVEAPIToken=root@pam!ahf={SECRET}"


def test_get_params_in_query():
    a, h = api(ok(1))
    assert a.get("/api2/json/x", a="1", b="x y") == 1
    assert h.calls[0][1] == "/api2/json/x?a=1&b=x+y" and h.calls[0][3] is None


def test_post_is_form_encoded():
    a, h = api(ok("UPID"))
    assert a.post("/api2/json/x", snapname="s 1", vmstate=0) == "UPID"
    m, _p, hd, body = h.calls[0]
    assert m == "POST" and hd["Content-Type"] == "application/x-www-form-urlencoded"
    assert body == b"snapname=s+1&vmstate=0"


def test_delete_params_in_query():
    a, h = api(ok(None))
    a.delete("/api2/json/x", force=1)
    assert h.calls[0][0] == "DELETE" and h.calls[0][1] == "/api2/json/x?force=1"
    assert h.calls[0][3] is None


def test_non_2xx_is_hvfailed_with_status():
    a, _ = api((500, {}, b"boom"))
    with pytest.raises(HvFailed, match="HTTP 500"):
        a.get("/x")


def test_bad_json():
    a, _ = api((200, {}, b"<html>"), (200, {}, b"{}"))
    with pytest.raises(HvFailed, match="unreadable"):
        a.get("/x")
    with pytest.raises(HvFailed, match="unreadable"):
        a.get("/x")


def test_timeout():
    a, _ = api(HvFailed("proxmox request failed (timed out)"))
    with pytest.raises(HvFailed, match="timed out"):
        a.get("/x")


def test_secret_absent_from_every_error():
    cases = [(500, {}, SECRET.encode()), (200, {}, SECRET.encode()), HvFailed("x")]
    for r in cases:
        a, _ = api(r)
        with pytest.raises(HvFailed) as e:
            a.get("/x")
        assert SECRET not in str(e.value) and SECRET not in repr(e.value)


def test_pve_path_quotes_segments():
    assert pve_path("nodes", "pve 1", "qemu", 101) == "/api2/json/nodes/pve%201/qemu/101"
    assert pve_path("a", "b/c") == "/api2/json/a/b%2Fc"


class Clock:
    def __init__(self):
        self.t, self.sleeps = 0.0, []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


def test_wait_task_ok():
    a, h = api(ok({"status": "running"}), ok({"status": "stopped", "exitstatus": "OK"}))
    c = Clock()
    assert wait_pve_task(a, "pve1", "UPID:x", 60, c.sleep, c.now) is True
    assert c.sleeps == [2.0] and h.calls[0][1] == "/api2/json/nodes/pve1/tasks/UPID%3Ax/status"


@pytest.mark.parametrize(
    ("status", "good"),
    [("WARNINGS: 1", True), ("WARNINGS: 12", True), ("WARNINGS: ", False), ("WARNINGS: 1 x", False),
     ("unexpected status", False), (None, False)],
)  # fmt: skip
def test_wait_task_warnings_is_done(status, good):
    a, _ = api(ok({"status": "stopped", "exitstatus": status}))
    c = Clock()
    assert wait_pve_task(a, "pve1", "u", 60, c.sleep, c.now) is good


def test_wait_task_failed():
    a, _ = api(ok({"status": "stopped", "exitstatus": "ERROR: boom"}))
    c = Clock()
    assert wait_pve_task(a, "pve1", "u", 60, c.sleep, c.now) is False


def test_wait_task_outlives_failed_status_reads():
    """decision 0050 (2026-12-22): a failed status read says nothing about the task."""
    running, done = ok({"status": "running"}), ok({"status": "stopped", "exitstatus": "OK"})
    a, h = api(running, HvFailed("timed out"), (502, {}, b""), running, HvFailed("x"), done)
    c = Clock()
    assert wait_pve_task(a, "pve1", "u", 60, c.sleep, c.now) is True
    assert len(h.calls) == 6


def test_wait_task_gives_up_after_failing_in_a_row():
    """decision 0050 (2026-12-22): POLL_FAIL_S of failed reads in a row, or the deadline, ends
    the wait with the read's own reason; never a result."""
    for limit, polls in ((3600, 61), (10, 6)):
        a, h = api(*[HvFailed("timed out")] * 100)
        c = Clock()
        with pytest.raises(HvFailed, match="timed out"):
            wait_pve_task(a, "pve1", "u", limit, c.sleep, c.now)
        assert len(h.calls) == polls


def test_wait_task_stops_at_once_on_another_certificate():
    """decision 0050: the pin is never retried."""
    a, h = api(CertMismatch("proxmox"), ok({"status": "stopped", "exitstatus": "OK"}))
    c = Clock()
    with pytest.raises(CertMismatch):
        wait_pve_task(a, "pve1", "u", 60, c.sleep, c.now)
    assert len(h.calls) == 1


def test_wait_task_deadline():
    a, _ = api(*[ok({"status": "running"})] * 10)
    c = Clock()
    with pytest.raises(HvFailed, match="deadline"):
        wait_pve_task(a, "pve1", "u", 5, c.sleep, c.now)


def test_pve_path_refuses_bad_segments():
    for bad in ("", ".", ".."):
        with pytest.raises(HvFailed, match="bad API path segment"):
            pve_path("nodes", bad, "x")


def test_non_ascii_credentials_refused_without_echo():
    bad = "sec\u20acret"
    with pytest.raises(HvFailed) as e:
        PveApi(CONN, bad, FakeHttps())
    assert bad not in str(e.value) and bad not in repr(e.value)
    with pytest.raises(HvFailed):
        PveApi(CONN, "", FakeHttps())
