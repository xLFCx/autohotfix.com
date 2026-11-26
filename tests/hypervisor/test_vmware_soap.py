# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""vim25 SOAP envelopes, session and task wait over a fake endpoint (decisions 0050, 0051)."""

import xml.etree.ElementTree as ET

import pytest

from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.vmware_soap import (
    POLL_S,
    MoRef,
    VimSession,
    envelope,
    retrieve,
    wait_vim_task,
    wait_vim_task_why,
)
from tests.hypervisor.vmware_fake import (
    COOKIE,
    FakeHttps,
    base_routes,
    fault,
    fixture,
    reply,
    task_state,
)

PASSWORD = "s3cr3t-<pw>&\"'"
TASK = MoRef("Task", "task-7")


def session(routes, mode="hostd"):
    f = FakeHttps({**base_routes(), **routes}, mode)
    return VimSession(f, "ahf@vsphere.local", PASSWORD), f


def test_soap_values_are_escaped():
    """decision 0051 rule 4: XML is built by ElementTree, a value never breaks the envelope."""
    nasty = "a<b>&c\"d'e"
    body = envelope("CreateSnapshot_Task", MoRef("VirtualMachine", "42"), {"description": nasty})
    assert b"a&lt;b&gt;&amp;c" in body and b"<b>" not in body
    call = next(iter(ET.fromstring(body).find("{http://schemas.xmlsoap.org/soap/envelope/}Body")))
    assert call.find("{urn:vim25}description").text == nasty
    this = call.find("{urn:vim25}_this")
    assert (this.get("type"), this.text) == ("VirtualMachine", "42")
    with pytest.raises(HvFailed, match="XML cannot carry") as e:
        envelope("Login", MoRef("SessionManager", "s"), {"password": "x\x00y"})
    assert "x\x00y" not in str(e.value)
    for lone in ("\ud800", "a\udfffb"):
        with pytest.raises(HvFailed, match="XML cannot carry"):
            envelope("CreateSnapshot_Task", MoRef("VirtualMachine", "42"), {"description": lone})


def test_fake_rejects_out_of_order_elements():
    """decision 0051: the fake enforces the vim25 xsd sequence, so every test checks the order."""
    f = FakeHttps(base_routes())
    swapped = envelope(
        "CreateSnapshot_Task", MoRef("VirtualMachine", "42"), {"description": "d", "name": "n"}
    )
    with pytest.raises(AssertionError, match="out of xsd order"):
        f.request("POST", "/sdk", {}, swapped)
    nested = envelope(
        "RetrievePropertiesEx",
        MoRef("PropertyCollector", "pc"),
        {"specSet": {"objectSet": {"obj": MoRef("VirtualMachine", "42")}, "propSet": {}}},
    )
    with pytest.raises(AssertionError, match="out of xsd order"):
        f.request("POST", "/sdk", {}, nested)
    inner = envelope(
        "RetrievePropertiesEx",
        MoRef("PropertyCollector", "pc"),
        {"specSet": {"propSet": {"pathSet": "a", "type": "VirtualMachine"}}},
    )
    with pytest.raises(AssertionError, match="out of xsd order"):
        f.request("POST", "/sdk", {}, inner)


def test_login_logout_and_cookie():
    """decision 0051: RetrieveServiceContent, Login, the cookie on later calls, Logout on exit."""
    s, f = session({})
    with s:
        assert s.search_index == MoRef("SearchIndex", "ha-searchindex")
        assert s.property_collector == MoRef("PropertyCollector", "ha-property-collector")
        s.call("Logout", MoRef("SessionManager", "ha-sessionmgr"))  # any later call
    assert f.methods() == ["RetrieveServiceContent", "Login", "Logout", "Logout"]
    login = f.calls[1]
    assert login["this"] == ("SessionManager", "ha-sessionmgr")
    assert f.arg(1, "userName") == "ahf@vsphere.local" and f.arg(1, "password") == PASSWORD
    for c in f.calls:
        assert c["http"] == ("POST", "/sdk")
        assert c["headers"]["SOAPAction"] == "urn:vim25/7.0"
    cookie = f"vmware_soap_session={COOKIE}"
    assert "Cookie" not in f.calls[0]["headers"]  # hostd: the first reply opens the session
    assert f.calls[1]["headers"]["Cookie"] == cookie and f.calls[2]["headers"]["Cookie"] == cookie
    assert s._cookie is None and s._password == ""  # nothing kept after the use
    with pytest.raises(HvFailed, match="logs in once"):
        s.__enter__()


def test_login_vcenter_style_cookie():
    """decision 0051: a vCenter-style server sets the cookie on Login; later calls carry it."""
    s, f = session({"RetrievePropertiesEx": task_state("success", obj="task-7")}, "vcenter")
    with s:
        assert wait_vim_task(s, TASK, 600, lambda _: None, lambda: 0.0)
    assert "Cookie" not in f.calls[1]["headers"]
    assert f.calls[2]["headers"]["Cookie"] == f"vmware_soap_session={COOKIE}"


def test_login_without_cookie_and_logout_failure():
    """decision 0051: no cookie is a failed login; a failed Logout does not mask the outcome."""
    f = FakeHttps({**base_routes()}, "vcenter")
    real = f.request

    def no_cookie(*a):
        st, _h, raw = real(*a)
        return st, {}, raw

    f.request = no_cookie
    with pytest.raises(HvFailed, match="no session cookie"), VimSession(f, "ahf", PASSWORD):
        pass
    s, f = session({"Logout": fault("gone")})
    with s:
        pass
    assert f.methods()[-1] == "Logout"


def test_fault_is_hvfailed_without_password():
    """decision 0051: a SOAP Fault is HvFailed with the faultstring and never the password."""
    s, _ = session({"Login": (500, fixture("fault_login.xml"))})
    with pytest.raises(HvFailed, match="incorrect user name or password") as e:
        s.__enter__()
    assert PASSWORD not in str(e.value) and e.value.__context__ is None
    echo = fault(PASSWORD.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    s, _ = session({"Login": echo})
    with pytest.raises(HvFailed) as e:
        s.__enter__()
    assert PASSWORD not in str(e.value) and "***" in str(e.value)
    s, _ = session({"Login": (503, b"busy")})
    with pytest.raises(HvFailed, match="HTTP 503"):
        s.__enter__()
    for raw in (b"not xml", reply("Other"), b'<!DOCTYPE x [<!ENTITY a "b">]><x/>'):
        s, _ = session({"Login": raw})
        with pytest.raises(HvFailed, match="unreadable|unexpected"):
            s.__enter__()


def test_retrieve_properties_shape():
    """decision 0051: RetrievePropertiesEx carries the type, paths and the object reference."""
    s, f = session({"RetrievePropertiesEx": fixture("vm_props.xml")})
    with s:
        got = retrieve(s, MoRef("VirtualMachine", "42"), ["runtime.powerState", "snapshot"])
    assert set(got) == {"runtime.powerState"} and got["runtime.powerState"].text == "poweredOn"
    el = f.calls[2]["el"]
    spec = el.find("{urn:vim25}specSet")
    assert spec.find("{urn:vim25}propSet/{urn:vim25}type").text == "VirtualMachine"
    assert [p.text for p in spec.findall("{urn:vim25}propSet/{urn:vim25}pathSet")] == [
        "runtime.powerState",
        "snapshot",
    ]
    obj = spec.find("{urn:vim25}objectSet/{urn:vim25}obj")
    assert (obj.get("type"), obj.text) == ("VirtualMachine", "42")
    assert f.calls[2]["this"] == ("PropertyCollector", "ha-property-collector")


VM42 = MoRef("VirtualMachine", "42")


def _rp(inner):
    return reply("RetrievePropertiesEx", f"<returnval>{inner}</returnval>")


def test_retrieve_fails_closed_on_missing_token_and_wrong_object():
    """decision 0051: a missingSet path, a paged reply or another object's data is HvFailed."""
    missing = _rp(
        '<objects><obj type="VirtualMachine">42</obj><missingSet><path>snapshot</path>'
        '<fault><fault xsi:type="NoPermission"/><localizedMessage>denied</localizedMessage>'
        "</fault></missingSet></objects>"
    )
    paged = _rp('<token>1</token><objects><obj type="VirtualMachine">42</obj></objects>')
    other = _rp('<objects><obj type="VirtualMachine">43</obj></objects>')
    for raw, why in ((missing, "could not read snapshot"), (paged, "paged"), (other, "another")):
        s, _ = session({"RetrievePropertiesEx": raw})
        with s, pytest.raises(HvFailed, match=why):
            retrieve(s, VM42, ["snapshot"])


class Clock:
    def __init__(self):
        self.t, self.slept = 0.0, []

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


def test_task_error_and_deadline():
    """decision 0051: Task.info.state polled every 2 s; error carries localizedMessage; deadline."""
    c = Clock()
    s, _ = session(
        {
            "RetrievePropertiesEx": [
                task_state("queued", obj="task-7"),
                task_state("running", obj="task-7"),
                task_state("success", obj="task-7"),
            ]
        }
    )
    with s:
        assert wait_vim_task(s, TASK, 600, c.sleep, c) is True
    assert c.slept == [POLL_S, POLL_S] and POLL_S == 2.0
    s, _ = session(
        {"RetrievePropertiesEx": task_state("error", "Insufficient disk space", "task-7")}
    )
    with s:
        assert wait_vim_task_why(s, TASK, 600, c.sleep, c) == (False, "Insufficient disk space")
        assert wait_vim_task(s, TASK, 600, c.sleep, c) is False
    c = Clock()
    s, _ = session({"RetrievePropertiesEx": task_state("running", obj="task-7")})
    with s, pytest.raises(HvFailed, match="did not finish before the deadline"):
        wait_vim_task(s, TASK, 10, c.sleep, c)
    assert c.t == 10.0
    s, _ = session({"RetrievePropertiesEx": task_state("weird", obj="task-7")})
    with s, pytest.raises(HvFailed, match="unreadable task state"):
        wait_vim_task(s, TASK, 10, c.sleep, c)
    s, _ = session({})
    with s, pytest.raises(HvFailed, match="did not return a task"):
        wait_vim_task(s, MoRef("VirtualMachine", "42"), 10, c.sleep, c)
