# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""ntfy, webhook and email transports against loopback servers (decisions 0062, 0041)."""

from __future__ import annotations

import hashlib
import http.client
import json
import shutil
import smtplib
import ssl
import subprocess
import sys
from pathlib import Path

import pytest

from autohotfix.config.model import Email, Ntfy, Webhook
from autohotfix.hypervisor.https import PinnedHttps
from autohotfix.notify import transports as tr
from autohotfix.notify.deliver import Send
from tests.notify.servers import Http, Smtp, make_cert, server_ctx

SECRET = "s3nt1nel-TOKEN-7f3a9c"
BODY_SENTINEL = "BODY-SENTINEL-do-not-echo"
AT = "2026-11-28T10:00:00+00:00"
SEND = Send(
    "n1", "host/web1.example/needs_human", "alert", "web1: needs you", "why\nmore", AT, "high"
)
needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


@pytest.fixture
def http_srv():
    s = Http().start()
    yield s
    s.close()


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("needs openssl")
    return make_cert(tmp_path_factory.mktemp("cert"))


@pytest.fixture
def https_srv(cert):
    s = Http().start(tls=server_ctx(*cert))
    yield s
    s.close()


@pytest.fixture
def trust(cert, monkeypatch):
    """The system trust store plus the test CA: the real CA + host name check path."""
    real = ssl.create_default_context

    def ctx(*a, **k):
        c = real(*a, **k)
        c.load_verify_locations(cafile=str(cert[1]))
        return c

    monkeypatch.setattr(ssl, "create_default_context", ctx)


@pytest.fixture
def secrets(tmp_path):
    def put(name: str, text: str = SECRET + "\n", mode: int = 0o600) -> Path:
        p = tmp_path / f"notify-{name}.secret"
        p.write_text(text)
        p.chmod(mode)
        return tmp_path

    return put


def _ntfy(port, scheme="http", auth=False, fp=None):
    return Ntfy("n1", f"{scheme}://127.0.0.1:{port}/", "ahf-alerts", auth, fp)


def _email(port, tls="none", user=None, to=("a@mail.example", "b@mail.example")):
    return Email("m1", "127.0.0.1", port, tls, user, "ahf@mail.example", to)


def _fail(ch, secrets_dir=None, send=SEND) -> tr.SendFailed:
    with pytest.raises(tr.SendFailed) as e:
        tr.send(ch, send, secrets_dir, AT)
    return e.value


def test_ntfy_posts_json(http_srv):
    """decision 0062 r2, decision 0041: a POST of JSON {topic, title, message, priority, tags}."""
    tr.send(_ntfy(http_srv.port), SEND, None, AT)
    [(method, path, headers, body)] = http_srv.requests
    doc = json.loads(body)
    assert (method, path) == ("POST", "/")
    assert headers["content-type"] == "application/json" and "authorization" not in headers
    assert doc["topic"] == "ahf-alerts" and doc["title"] == "web1: needs you"
    assert doc["message"] == "why\nmore" and doc["priority"] == 4
    assert isinstance(doc["tags"], list) and set(doc) == {
        "topic",
        "title",
        "message",
        "priority",
        "tags",
    }


def test_ntfy_priority_mapping():
    """decision 0062 r2: high/default/low map to ntfy's 4/3/2."""
    for pri, n in (("high", 4), ("default", 3), ("low", 2)):
        s = Send("n1", "k", "recovered", "t", "b", AT, pri)
        assert json.loads(tr.http_request(_ntfy(1), s, AT)[1])["priority"] == n


def test_urgent_ntfy_5():
    """decision 0061 r5 (0080): `urgent` is ntfy priority 5; the webhook carries no priority."""
    s = Send("n1", "k", "alert", "t", "b", AT, "urgent")
    assert json.loads(tr.http_request(_ntfy(1), s, AT)[1])["priority"] == 5


def _mail(priority):
    s = Smtp().start()
    try:
        tr.send(_email(s.port), Send("m1", "k", "alert", "web1: t", "b", AT, priority), None, AT)
    finally:
        s.close()
    return s.messages[0][2].decode()


def test_urgent_email_importance_header():
    text = _mail("urgent")
    assert "Importance: high" in text and "Subject: web1: t" in text


def test_high_email_no_header():
    for pri in ("high", "default", "low"):
        assert "Importance" not in _mail(pri)


def test_webhook_posts_json_fields(http_srv):
    """decision 0062 r3, decision 0041: JSON {key, event, title, body, since, at}."""
    ch = Webhook("w1", f"http://127.0.0.1:{http_srv.port}/hook/in", False, None)
    tr.send(ch, SEND, None, AT)
    [(method, path, headers, body)] = http_srv.requests
    assert (method, path, headers["content-type"]) == ("POST", "/hook/in", "application/json")
    assert json.loads(body) == {
        "key": SEND.key,
        "event": "alert",
        "title": SEND.title,
        "body": SEND.body,
        "since": AT,
        "at": AT,
    }


def test_http_request_is_pure_and_has_no_authorization():
    """decision 0062 r5, decision 0044: the built request never carries the secret."""
    ch = Webhook("w1", "https://hooks.example/x", True, None)
    path, body, headers = tr.http_request(ch, SEND, AT)
    assert path == "/x" and "Authorization" not in headers and b"Bearer" not in body
    assert tr.http_request(ch, SEND, AT) == (path, body, headers)


def test_auth_sends_bearer_from_secret_file(https_srv, trust, secrets, cert):
    """decision 0062 r5/r6, decision 0041: Bearer from notify-<name>.secret over verified TLS."""
    d = secrets("n1")
    tr.send(_ntfy(https_srv.port, "https", auth=True), SEND, d, AT)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert[1].read_text())).digest()
    d = secrets("w1")
    tr.send(Webhook("w1", f"https://127.0.0.1:{https_srv.port}/", True, pin), SEND, d, AT)
    assert [r[2]["authorization"] for r in https_srv.requests] == [f"Bearer {SECRET}"] * 2
    assert tr.notify_secret_path(d, _ntfy(1)) == d / "notify-n1.secret"


def test_auth_missing_secret_fails_naming_path_not_text(https_srv, trust, secrets, tmp_path):
    """decision 0062 r5, decision 0044, decision 0041: the failure names the path, sends nothing."""
    ch = _ntfy(https_srv.port, "https", auth=True)
    e = _fail(ch, tmp_path)
    assert "notify-n1.secret" in e.why and "missing" in e.why
    assert "secret" in _fail(ch, None).why
    secrets("n1", mode=0o644)
    e = _fail(ch, tmp_path)
    assert "0644" in e.why and SECRET not in str(e)
    assert https_srv.requests == []


def test_non_2xx_fails_with_status_only(http_srv):
    """decision 0062 r6, decision 0041: a non-2xx is `http <status>`, never the body."""
    http_srv.status, http_srv.reply = 500, BODY_SENTINEL.encode()
    e = _fail(_ntfy(http_srv.port))
    assert e.why == "http 500" and BODY_SENTINEL not in str(e) + repr(e)


def test_redirect_not_followed(http_srv):
    """decision 0062 r6, decision 0041: a 302 fails; the redirect target receives nothing."""
    other = Http().start()
    try:
        http_srv.status, http_srv.location = 302, f"http://127.0.0.1:{other.port}/"
        assert _fail(_ntfy(http_srv.port)).why == "http 302"
        assert len(http_srv.requests) == 1
    finally:
        other.close()
    assert other.requests == []


@needs_openssl
def test_pin_mismatch_sends_no_bytes(https_srv, secrets):
    """decision 0062 r6, decision 0050, decision 0041: a pin mismatch closes before any byte."""
    d = secrets("n1")
    ch = _ntfy(https_srv.port, "https", auth=True, fp=b"\x01" * 32)
    e = _fail(ch, d)
    assert e.why == "certificate does not match the pinned fingerprint"
    https_srv.close()
    assert https_srv.requests == [] and https_srv.peeked and set(https_srv.peeked) == {0}


@needs_openssl
def test_https_untrusted_ca_fails(https_srv):
    """decision 0062 r6, decision 0041: without a pin the CA is verified; a self-signed cert fails."""
    e = _fail(_ntfy(https_srv.port, "https"))
    assert e.why.startswith("connection failed (") and https_srv.requests == []


def test_http_never_carries_a_secret_or_a_pin(http_srv, secrets):
    """decision 0062 r6, decision 0041: auth or a pin over http fails before connecting."""
    d = secrets("n1")
    assert "https" in _fail(_ntfy(http_srv.port, auth=True), d).why
    assert "https" in _fail(_ntfy(http_srv.port, fp=b"\x01" * 32)).why
    assert http_srv.requests == []


def test_connection_refused_is_type_only():
    """decision 0062 r6, decision 0041: an unreachable server fails with the exception type."""
    srv = Http().start()
    port = srv.port
    srv.close()
    assert _fail(_ntfy(port)).why == "connection failed (ConnectionRefusedError)"


def test_email_plain_delivers():
    """decision 0062 r4, decision 0041: tls none delivers to every recipient with the headers."""
    s = Smtp().start()
    try:
        tr.send(_email(s.port), SEND, None, AT)
    finally:
        s.close()
    [(frm, rcpts, data)] = s.messages
    assert frm == "ahf@mail.example" and rcpts == ["a@mail.example", "b@mail.example"]
    text = data.decode()
    assert "Subject: web1: needs you" in text and "To: a@mail.example, b@mail.example" in text
    for h in ("From: ahf@mail.example", "Date: ", "Message-ID: <"):
        assert h in text
    assert "why" in text and "@mail.example>" in text.split("Message-ID: ", 1)[1]


def test_email_starttls_login_uses_secret(cert, trust, secrets):
    """decision 0062 r4/r5, decision 0041: STARTTLS verified, then the secret as the password."""
    s = Smtp(tls=server_ctx(*cert)).start()
    try:
        tr.send(_email(s.port, "starttls", "ahf"), SEND, secrets("m1"), AT)
    finally:
        s.close()
    assert s.auths == [SECRET] and len(s.messages) == 1


def test_email_refused_recipient_fails():
    """decision 0062 r6, decision 0041: one refused recipient is a failure, with the count.
    Launch review r7: when the others accepted, it is `PartlySent`, naming who got it."""
    s = Smtp(refuse=frozenset({"b@mail.example"})).start()
    try:
        e = _fail(_email(s.port))
        assert isinstance(e, tr.PartlySent) and e.why == "recipients refused: 1"
        assert e.delivered == ("a@mail.example",) and e.refused == ("b@mail.example",)
        assert e.__cause__ is None and e.__context__ is None
        assert [m[1] for m in s.messages] == [["a@mail.example"]]
        e = _fail(_email(s.port, to=("b@mail.example",)))
        assert e.why == "recipients refused: 1" and not isinstance(e, tr.PartlySent)
    finally:
        s.close()


def _frames_free_of(e: BaseException, needle: str) -> bool:
    tb = e.__traceback__
    while tb is not None:
        f = tb.tb_frame
        mine = f.f_code.co_filename.endswith("transports.py")
        if mine and any(needle in repr(v) for v in f.f_locals.values()):
            return False
        tb = tb.tb_next
    return True


def test_no_secret_in_any_failure_text(https_srv, trust, secrets, cert):
    """decision 0062 r5, decision 0044, decision 0041: a sentinel secret is in no failure."""
    d = secrets("n1")
    secrets("m1")
    https_srv.status, https_srv.reply = 401, (SECRET + BODY_SENTINEL).encode()
    errors = [_fail(_ntfy(https_srv.port, "https", auth=True), d)]  # auth failure, echoing body
    https_srv.status = 500
    errors.append(_fail(_ntfy(https_srv.port, "https", auth=True), d))
    dead = Http().start(tls=server_ctx(*cert))
    port = dead.port
    dead.close()
    errors.append(_fail(_ntfy(port, "https", auth=True), d))  # connection refused
    for kw in ({"refuse": frozenset({"a@mail.example"})}, {"auth_ok": False}):
        s = Smtp(tls=server_ctx(*cert), **kw).start()
        try:
            errors.append(_fail(_email(s.port, "starttls", "ahf", ("a@mail.example",)), d))
        finally:
            s.close()
    whys = [e.why for e in errors]
    assert whys[:3] == ["http 401", "http 500", "connection failed (ConnectionRefusedError)"]
    assert whys[3] == "recipients refused: 1" and whys[4].startswith("smtp authentication")
    for e in errors:
        assert SECRET not in str(e) + repr(e) + e.why and BODY_SENTINEL not in str(e)
        assert e.__cause__ is None and e.__context__ is None
        assert _frames_free_of(e, SECRET)


def test_transports_looked_up_at_call_time(monkeypatch):
    """decision 0062, decision 0041: http.client and smtplib are read when send is called."""
    seen = []

    class FakeResp:
        status = 204

    class FakeConn:
        def __init__(self, host, port, timeout):
            seen.append(("http", host, port, timeout))

        def request(self, method, path, body=None, headers=None):
            seen.append((method, path))

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    class FakeSmtpSsl:
        def __init__(self, host, port, context, timeout, local_hostname):
            seen.append(("smtps", host, port, timeout, isinstance(context, ssl.SSLContext)))
            seen.append(("ehlo", local_hostname))

        def send_message(self, msg):
            seen.append(("msg", msg["To"]))
            return {}

        def quit(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPConnection", FakeConn)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSmtpSsl)
    tr.send(Ntfy("n1", "http://ntfy.example/p", "t", False, None), SEND, None, AT)
    tr.send(_email(465, "tls", to=("a@mail.example",)), SEND, None, AT)
    assert seen == [
        ("http", "ntfy.example", 80, 10),
        ("POST", "/p"),
        ("smtps", "127.0.0.1", 465, 20, True),
        ("ehlo", "mail.example"),
        ("msg", "a@mail.example"),
    ]


def test_pinned_https_accepts_notify_kinds():
    """decision 0062 r6, decision 0050: the pin client accepts ntfy and webhook kinds."""
    for k in ("ntfy", "webhook", "proxmox", "vmware"):
        PinnedHttps("127.0.0.1", 1, b"\0" * 32, kind=k)
    with pytest.raises(ValueError, match="ntfy.*proxmox.*vmware.*webhook"):
        PinnedHttps("127.0.0.1", 1, b"\0" * 32, kind="other")


def test_hypervisor_secret_unchanged():
    """decision 0044, decision 0041: the hypervisor secret tests still pass on the shared reader."""
    root = Path(__file__).resolve().parents[2]
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
        + [str(root / "tests/hypervisor/test_secret.py")],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r.returncode == 0, r.stdout[-2000:]


@pytest.mark.parametrize(
    "to, refuse",
    [
        # G1 review PoC: a config address with a comma is two SMTP recipients; "a" maps to
        # no config entry, so who got it cannot be told
        (("a,ok@mail.example", "c@mail.example"), {"a"}),
        # one refused key that two config entries name
        (("b@mail.example", "<b@mail.example>", "c@mail.example"), {"b@mail.example"}),
    ],
)
def test_partly_sent_only_when_every_refused_key_maps_to_one_config_entry(to, refuse):
    """G1 fix round 1 (launch review r7): PartlySent names config entries, so each refused RCPT
    key must map to exactly one entry (each entry one address); otherwise it is a plain
    SendFailed: fail closed, the alert is sent again next pass."""
    s = Smtp(refuse=frozenset(refuse)).start()
    try:
        e = _fail(_email(s.port, to=to))
        assert type(e) is tr.SendFailed and e.why.startswith("recipients refused: 1"), repr(e)
        assert e.__cause__ is None and e.__context__ is None
    finally:
        s.close()
