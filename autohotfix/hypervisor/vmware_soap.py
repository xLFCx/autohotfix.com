# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""vSphere vim25 SOAP over the pinned HTTPS: envelopes, session, task wait (decisions 0050, 0051).

EXPERIMENTAL: built from the public vim25 WSDL shapes and tested against hand-written responses
only. Every envelope is built with ElementTree (0043): no value is ever formatted into XML text. The
session cookie lives in this object only; the password is used for Login and then dropped.
"""

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Self

from autohotfix.hypervisor.base import Clock, HvFailed, Sleep
from autohotfix.hypervisor.https import PinnedHttps

NS_SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
NS_VIM = "urn:vim25"
NS_XSI = "http://www.w3.org/2001/XMLSchema-instance"
SOAP_ACTION = "urn:vim25/7.0"
POLL_S = 2.0
_COOKIE = re.compile(r"vmware_soap_session=([^;\s]+)")
# XML 1.0 cannot carry these at all (nor UTF-8 a lone surrogate); refuse rather than send a
# malformed envelope.
_NOT_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_TASK_STATES = frozenset({"queued", "running", "success", "error"})

ET.register_namespace("soapenv", NS_SOAP)
ET.register_namespace("vim25", NS_VIM)  # a QName in xsi:type needs a declared prefix
ET.register_namespace("xsi", NS_XSI)


@dataclass(frozen=True)
class MoRef:
    type: str
    value: str


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def kids(el: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in el if local(c.tag) == name]


def kid(el: ET.Element | None, name: str) -> ET.Element | None:
    if el is None:
        return None
    return next((c for c in el if local(c.tag) == name), None)


def text(el: ET.Element | None, name: str) -> str | None:
    c = kid(el, name)
    return c.text if c is not None and c.text is not None else None


def xsi_type(el: ET.Element) -> str:
    return el.get(f"{{{NS_XSI}}}type", "").rsplit(":", 1)[-1]


def moref(el: ET.Element | None) -> MoRef:
    t = el.get("type") if el is not None else None
    v = (el.text or "").strip() if el is not None else ""
    if not t or not v:
        raise HvFailed("vmware returned an unreadable object reference")
    return MoRef(t, v)


def _put(parent: ET.Element, name: str, value: object) -> None:
    if isinstance(value, (list, tuple)):
        for item in value:
            _put(parent, name, item)
        return
    el = ET.SubElement(parent, f"{{{NS_VIM}}}{name}")
    if isinstance(value, MoRef):
        el.set("type", value.type)
        value = value.value
    if isinstance(value, dict):
        for k, v in value.items():
            if k == "xsi_type":  # a subtype of the declared element type, e.g. TraversalSpec
                el.set(f"{{{NS_XSI}}}type", f"vim25:{v}")
            else:
                _put(el, k, v)
        return
    if isinstance(value, bool):
        value = "true" if value else "false"
    elif not isinstance(value, (str, int)):
        raise HvFailed(f"cannot send a {type(value).__name__} in a SOAP request")
    s = str(value)
    if _NOT_XML.search(s):
        raise HvFailed(f"refusing a value for {name} that XML cannot carry")  # value never echoed
    el.text = s


def envelope(method: str, this: MoRef, args: dict) -> bytes:
    env = ET.Element(f"{{{NS_SOAP}}}Envelope")
    body = ET.SubElement(env, f"{{{NS_SOAP}}}Body")
    call = ET.SubElement(body, f"{{{NS_VIM}}}{method}")
    _put(call, "_this", this)
    for k, v in args.items():
        if v is not None:  # an omitted optional argument is left out, not sent empty
            _put(call, k, v)
    return ET.tostring(env, encoding="utf-8", xml_declaration=True)


def parse_reply(method: str, raw: bytes, scrub: str = "") -> ET.Element:
    """The <MethodResponse> element; a SOAP Fault becomes HvFailed with the fault string only."""
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise HvFailed("vmware returned an unreadable SOAP response")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        raise HvFailed("vmware returned an unreadable SOAP response") from None
    body = kid(root, "Body") if local(root.tag) == "Envelope" else None
    first = next(iter(body), None) if body is not None else None
    if first is None:
        raise HvFailed("vmware returned an unreadable SOAP response")
    if local(first.tag) == "Fault":
        why = (text(first, "faultstring") or "").strip()
        if not why:
            d = kid(first, "detail")
            inner = next(iter(d), None) if d is not None else None
            why = local(inner.tag) if inner is not None else "no fault string"
        if scrub:
            why = why.replace(scrub, "***")
        raise HvFailed(f"vmware {method} failed: {why[:300]}")
    if local(first.tag) != f"{method}Response":
        raise HvFailed(f"vmware returned an unexpected reply to {method}")
    return first


class VimSession:
    """`with VimSession(https, user, password) as s:` logs in on enter and out on exit."""

    def __init__(self, https: PinnedHttps, user: str, password: str) -> None:
        for v in (user, password):
            if not isinstance(v, str) or not v or _NOT_XML.search(v):
                raise HvFailed("vmware credentials must be non-empty text XML can carry")
        self._https, self._user, self._password = https, user, password
        self._cookie: str | None = None
        self.search_index: MoRef | None = None
        self.property_collector: MoRef | None = None
        self.root_folder: MoRef | None = None
        self._session_manager: MoRef | None = None

    def call(self, method: str, this: MoRef, **args: object) -> ET.Element:
        body = envelope(method, this, args)
        headers = {
            "Content-Type": "text/xml; charset=utf-8",
            "SOAPAction": SOAP_ACTION,
            "Accept": "text/xml",
        }
        if self._cookie:
            headers["Cookie"] = f"vmware_soap_session={self._cookie}"
        status, h, raw = self._https.request("POST", "/sdk", headers, body)
        got = _COOKIE.search(str(h.get("set-cookie", "")))
        if got:
            self._cookie = got.group(1)
        if status != 200 and status != 500:  # a SOAP Fault comes back as HTTP 500
            raise HvFailed(f"vmware SOAP {method} returned HTTP {status}")
        return parse_reply(method, raw, self._password)

    def __enter__(self) -> Self:
        if not self._password:
            raise HvFailed("a VimSession logs in once; make a new one for each use")
        sc = kid(self.call("RetrieveServiceContent", MoRef("ServiceInstance", "ServiceInstance")),
                 "returnval")  # fmt: skip
        if sc is None:
            raise HvFailed("vmware returned no service content")
        sm = moref(kid(sc, "sessionManager"))
        self.search_index = moref(kid(sc, "searchIndex"))
        self.root_folder = moref(kid(sc, "rootFolder"))
        self.property_collector = moref(kid(sc, "propertyCollector"))
        try:  # call() scrubs the password out of any fault string while it is still set
            self.call("Login", sm, userName=self._user, password=self._password)
        finally:
            self._password = ""
        if not self._cookie:
            raise HvFailed("vmware Login returned no session cookie")
        self._session_manager = sm
        return self

    def __exit__(self, *exc: object) -> None:
        sm, self._session_manager = self._session_manager, None
        try:
            if sm is not None:
                self.call("Logout", sm)
        except HvFailed:
            pass  # the server expires the session; a failed logout must not mask the outcome
        finally:
            self._cookie = None


def retrieve(s: VimSession, obj: MoRef, paths: list[str]) -> dict[str, ET.Element]:
    """RetrievePropertiesEx for one object: {path: <val>}; an unset property is absent."""
    if s.property_collector is None:
        raise HvFailed("vmware session is not logged in")
    spec = {
        "propSet": {"type": obj.type, "pathSet": paths},
        "objectSet": {"obj": obj, "skip": False},
    }
    reply = s.call("RetrievePropertiesEx", s.property_collector, specSet=spec, options={})
    out: dict[str, ET.Element] = {}
    rv = kid(reply, "returnval")
    if rv is None:
        return out
    if kid(rv, "token") is not None:
        raise HvFailed("vmware returned a paged property result for one object")
    objs = kids(rv, "objects")
    if len(objs) > 1:
        raise HvFailed("vmware returned properties for more than one object")
    for objects in objs:
        if moref(kid(objects, "obj")) != obj:
            raise HvFailed(f"vmware returned properties of another object than {obj.value}")
        for m in kids(objects, "missingSet"):  # a property the server could not read
            path = text(m, "path")
            if path in paths:
                raise HvFailed(f"vmware could not read {path} of {obj.value}")
        for p in kids(objects, "propSet"):
            name, val = text(p, "name"), kid(p, "val")
            if name in paths and val is not None:
                out[name] = val
    return out


def wait_vim_task_why(
    s: VimSession, task: MoRef, timeout_s: float, sleep: Sleep, clock: Clock
) -> tuple[bool, str]:
    """(True, "") on success, (False, localizedMessage or "") on error; HvFailed past the
    deadline."""
    if task.type != "Task":
        raise HvFailed("vmware did not return a task")
    deadline = clock() + timeout_s
    while True:
        props = retrieve(s, task, ["info.state", "info.error"])
        state = (props["info.state"].text or "").strip() if "info.state" in props else ""
        if state not in _TASK_STATES:
            raise HvFailed("vmware returned an unreadable task state")
        if state == "success":
            return True, ""
        if state == "error":
            return False, (text(props.get("info.error"), "localizedMessage") or "").strip()
        if clock() >= deadline:
            raise HvFailed("vmware task did not finish before the deadline")
        sleep(POLL_S)


def wait_vim_task(s: VimSession, task: MoRef, timeout_s: float, sleep: Sleep, clock: Clock) -> bool:
    return wait_vim_task_why(s, task, timeout_s, sleep, clock)[0]
