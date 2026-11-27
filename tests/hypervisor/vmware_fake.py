# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A fake vim25 endpoint behind the PinnedHttps interface, for the VMware tests (decision 0051).

Routes are keyed by (SOAP method, _this value) or by method alone; a value is reply bytes, a list
of replies served in order (the last one repeats), an exception, or a callable given the parsed
call element. Every request is parsed and recorded.
"""

import xml.etree.ElementTree as ET
from pathlib import Path

FIX = Path(__file__).parent / "fixtures" / "vmware"
COOKIE = '"52b5d1f0-0000-4000-8000-00000000c0de"'
SOAP = "http://schemas.xmlsoap.org/soap/envelope/"


def fixture(name: str) -> bytes:
    return (FIX / name).read_bytes()


def env(inner: str) -> bytes:
    return (
        f'<soapenv:Envelope xmlns:soapenv="{SOAP}" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>'
        f"{inner}</soapenv:Body></soapenv:Envelope>"
    ).encode()


def reply(method: str, inner: str = "") -> bytes:
    return env(f'<{method}Response xmlns="urn:vim25">{inner}</{method}Response>')


def fault(msg: str) -> tuple[int, bytes]:
    return 500, env(
        f"<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>{msg}</faultstring>"
        "</soapenv:Fault>"
    )


def props(obj: str, otype: str, **vals: str) -> bytes:
    """RetrievePropertiesEx reply; keys use '__' for '.' (runtime__powerState)."""
    sets = "".join(
        f"<propSet><name>{k.replace('__', '.')}</name><val>{v}</val></propSet>"
        for k, v in vals.items()
    )
    return reply(
        "RetrievePropertiesEx",
        f'<returnval><objects><obj type="{otype}">{obj}</obj>{sets}</objects></returnval>',
    )


def task(value: str) -> str:
    return f'<returnval type="Task">{value}</returnval>'


def task_state(state: str, msg: str = "", obj: str = "task-1") -> bytes:
    out = props(obj, "Task", info__state=state)
    if msg:
        out = out.replace(
            b"</objects>",
            b"<propSet><name>info.error</name><val><localizedMessage>"
            + msg.encode()
            + b"</localizedMessage></val></propSet></objects>",
        )
    return out


# The xsd sequence of every request element sent (vim25 WSDL). hostd/vpxd deserialize strictly
# in this order, so the fake checks EVERY request against it.
WSDL_ORDER = {
    "RetrieveServiceContent": ["_this"],
    "Login": ["_this", "userName", "password", "locale"],
    "Logout": ["_this"],
    "FindByUuid": ["_this", "datacenter", "uuid", "vmSearch", "instanceUuid"],
    "RetrievePropertiesEx": ["_this", "specSet", "options"],
    "CreateSnapshot_Task": ["_this", "name", "description", "memory", "quiesce"],
    "RemoveSnapshot_Task": ["_this", "removeChildren", "consolidate"],
    "RevertToSnapshot_Task": ["_this", "host", "suppressPowerOn"],
    "PowerOnVM_Task": ["_this", "host"],
    "ContinueRetrievePropertiesEx": ["_this", "token"],
}
NESTED_ORDER = {  # by element name inside a request
    "specSet": ["propSet", "objectSet", "reportMissingObjectsInResults"],  # PropertyFilterSpec
    "propSet": ["type", "all", "pathSet"],  # PropertySpec
    "objectSet": ["obj", "skip", "selectSet"],  # ObjectSpec
    "options": ["maxObjects"],  # RetrieveOptions
    "selectSet": ["name", "type", "path", "skip", "selectSet"],  # SelectionSpec / TraversalSpec
}


def check_order(el: ET.Element, order: list[str], where: str) -> None:
    """The child local names must be an in-order subsequence of `order` (repeats allowed)."""
    at = 0
    for c in el:
        name = c.tag.rsplit("}", 1)[-1]
        assert name in order, f"{where}: unexpected element {name}"
        i = order.index(name)
        assert i >= at, f"{where}: {name} is out of xsd order {order}"
        at = i
        if name in NESTED_ORDER:
            check_order(c, NESTED_ORDER[name], name)


class FakeHttps:
    """mode "hostd": the FIRST reply sets the session cookie and Login authenticates it (ESXi).
    mode "vcenter": Login sets the cookie. Calls other than the first two need the session."""

    kind = "vmware"

    def __init__(self, routes: dict, mode: str = "hostd") -> None:
        self.routes = dict(routes)
        self.calls: list[dict] = []
        self.mode, self.issued, self.authed = mode, False, False

    def request(self, method, path, headers, body):
        root = ET.fromstring(body)
        call = next(iter(root.find(f"{{{SOAP}}}Body")))
        name = call.tag.rsplit("}", 1)[-1]
        assert name in WSDL_ORDER, f"no WSDL order recorded for {name}"
        check_order(call, WSDL_ORDER[name], name)
        this = call.find("{urn:vim25}_this")
        self.calls.append(
            {
                "http": (method, path),
                "headers": dict(headers),
                "body": body,
                "method": name,
                "this": (this.get("type"), this.text),
                "el": call,
            }
        )
        sent = headers.get("Cookie") == f"vmware_soap_session={COOKIE}"
        if name not in ("RetrieveServiceContent", "Login") and not (self.authed and sent):
            return fault("The session is not authenticated.")
        key = (name, this.text) if (name, this.text) in self.routes else name
        v = self.routes[key]
        if callable(v):
            v = v(call)
        if isinstance(v, list):
            v = v.pop(0) if len(v) > 1 else v[0]
        if isinstance(v, Exception):
            raise v
        status, raw = v if isinstance(v, tuple) else (200, v)
        hdrs = {}
        cookie = f"vmware_soap_session={COOKIE}; Path=/; HttpOnly; Secure;"
        if self.mode == "hostd" and not self.issued:
            hdrs["set-cookie"], self.issued = cookie, True
        if name == "Login" and status == 200:
            if self.mode == "vcenter":
                hdrs["set-cookie"] = cookie
                self.authed = True
            else:
                self.authed = sent  # Login authenticates the session the first reply opened
        return status, hdrs, raw

    def methods(self) -> list[str]:
        return [c["method"] for c in self.calls]

    def arg(self, i: int, name: str) -> str | None:
        el = self.calls[i]["el"].find(f"{{urn:vim25}}{name}")
        return None if el is None else el.text


def base_routes() -> dict:
    return {
        "RetrieveServiceContent": fixture("service_content.xml"),
        "Login": reply("Login", "<returnval><key>s1</key><userName>ahf</userName></returnval>"),
        "Logout": reply("Logout"),
    }


def objects_router(by_obj: dict):
    """A RetrievePropertiesEx route answering per object (specSet/objectSet/obj)."""

    def route(call):
        obj = call.find("{urn:vim25}specSet/{urn:vim25}objectSet/{urn:vim25}obj").text
        v = by_obj[obj]
        if isinstance(v, list):
            return v.pop(0) if len(v) > 1 else v[0]
        return v

    return route
