# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import dataclasses

import pytest

from autohotfix.config._validate import Failure
from autohotfix.config.model import Email, Ntfy, Webhook
from autohotfix.config.notify import parse_channels, secret_needed

P = "$.global.notify"
FP = "ab" * 32


def ntfy(**kw):
    return {"name": "n1", "kind": "ntfy", "url": "https://ntfy.example/x", "topic": "alerts"} | kw


def hook(**kw):
    return {"name": "w1", "kind": "webhook", "url": "https://hooks.example/in"} | kw


def mail(**kw):
    return {
        "name": "m1",
        "kind": "email",
        "smtp_host": "mail.example",
        "from": "ahf@mail.example",
        "to": ["ops@mail.example"],
    } | kw


def bad(items):
    with pytest.raises(Failure) as ei:
        parse_channels(items, P)
    return ei.value


def test_each_kind_loads():
    """Decision 0062 r1-r4: one of each kind, defaults filled, fingerprint normalised to bytes."""
    n, w, m = parse_channels([ntfy(tls_fingerprint=":".join(["AB"] * 32)), hook(), mail()], P)
    assert n == Ntfy("n1", "https://ntfy.example/x", "alerts", False, bytes.fromhex(FP))
    assert w == Webhook("w1", "https://hooks.example/in", False, None)
    assert m == Email("m1", "mail.example", 587, "starttls", None, "ahf@mail.example",
                      ("ops@mail.example",))  # fmt: skip
    assert parse_channels([], P) == ()


def test_unknown_kind_and_field_fail():
    """Decision 0062 r1: unknown kinds and fields fail, naming the entry."""
    assert bad([ntfy(), hook(kind="pager")]).json_path == f"{P}[1].kind"
    assert bad([ntfy(), ntfy(name="n2", typo=1)]).json_path == f"{P}[1].typo"
    assert bad([hook(topic="x")]).json_path == f"{P}[0].topic"  # foreign to webhook
    assert bad([ntfy(smtp_host="h")]).json_path == f"{P}[0].smtp_host"
    assert bad([{"name": "a"}]).json_path == f"{P}[0]"
    assert bad(["ntfy"]).json_path == f"{P}[0]"
    assert bad({}).json_path == P
    assert bad([ntfy(name="-x")]).json_path == f"{P}[0].name"


def test_duplicate_channel_name_fails():
    """Decision 0062 r1: names are unique (case-insensitively)."""
    assert bad([ntfy(), hook(name="N1")]).json_path == f"{P}[1].name"


def test_http_with_auth_is_failure():
    """Decision 0062 r6: http plus auth fails."""
    assert bad([ntfy(url="http://ntfy.example/", auth=True)]).json_path == f"{P}[0].auth"
    assert bad([hook(url="http://hooks.example/", auth=True)]).json_path == f"{P}[0].auth"


def test_http_without_auth_loads():
    """Decision 0062 r6."""
    assert parse_channels([ntfy(url="http://ntfy.example:8080/a/b")], P)[0].auth is False


def test_tls_none_with_user_is_failure():
    """Decision 0062 r6: no clear-text password."""
    assert bad([mail(tls="none", user="u")]).json_path == f"{P}[0].tls"
    assert parse_channels([mail(tls="none")], P)[0].port == 25


@pytest.mark.parametrize(
    "url",
    [
        "https://ntfy.example/x?a=1",
        "https://ntfy.example/x?",
        "https://ntfy.example/x#f",
        "https://user@ntfy.example/x",
        "https://u:p@ntfy.example/x",
        "https://ntfy.example:99999/x",
        "ftp://ntfy.example/x",
        "https://",
    ],
)
def test_url_with_query_or_userinfo_fails(url):
    """Decision 0062 r2: no query, fragment or userinfo; http(s) only."""
    assert bad([ntfy(url=url)]).json_path == f"{P}[0].url"
    assert bad([hook(url=url)]).json_path == f"{P}[0].url"


def test_bad_fingerprint_fails():
    """Decision 0062 r2 via 0050 r2."""
    assert bad([ntfy(tls_fingerprint="abc")]).json_path == f"{P}[0].tls_fingerprint"


def test_fingerprint_with_http_url_fails():
    """Decision 0062 r2: a TLS pin needs an https url (over http it would pin nothing)."""
    for mk in (ntfy, hook):
        e = bad([mk(url="http://ntfy.example", tls_fingerprint=FP)])
        assert e.json_path == f"{P}[0].tls_fingerprint" and "a pin needs an https url" in str(e)


def test_topic_shape():
    """Decision 0062 r2."""
    for t in ("a/b", "", "x" * 65, "a b"):
        assert bad([ntfy(topic=t)]).json_path == f"{P}[0].topic"
    assert bad([{k: v for k, v in ntfy().items() if k != "topic"}]).json_path == f"{P}[0]"
    assert parse_channels([ntfy(topic="A_b-9" * 12)], P)[0].topic == "A_b-9" * 12


def test_to_count_1_to_10():
    """Decision 0062 r4."""
    ok = [f"u{i}@mail.example" for i in range(10)]
    assert len(parse_channels([mail(to=ok)], P)[0].to) == 10
    for to in ([], ok + ["x@mail.example"]):
        assert bad([mail(to=to)]).json_path == f"{P}[0].to"
    assert bad([mail(to=["ops@mail.example", "nope"])]).json_path == f"{P}[0].to[1]"
    assert bad([mail(to="ops@mail.example")]).json_path == f"{P}[0].to"
    assert bad([mail(**{"from": "a b@x"})]).json_path == f"{P}[0].from"


def test_email_default_ports():
    """Decision 0062 r4: 587 / 465 / 25, explicit port wins, range 1-65535."""
    ports = {t: parse_channels([mail(tls=t)], P)[0].port for t in ("starttls", "tls", "none")}
    assert ports == {"starttls": 587, "tls": 465, "none": 25}
    assert parse_channels([mail(port=2525)], P)[0].port == 2525
    assert bad([mail(port=0)]).json_path == f"{P}[0].port"
    assert bad([mail(port=65536)]).json_path == f"{P}[0].port"
    assert bad([mail(tls="ssl")]).json_path == f"{P}[0].tls"


def test_secret_needed_cases():
    """Decision 0062 r5: auth true (ntfy, webhook) or an email user."""
    n0, n1, w0, w1, m0, m1 = parse_channels(
        [ntfy(), ntfy(name="a", auth=True), hook(), hook(name="b", auth=True),
         mail(), mail(name="c", user="u")], P)  # fmt: skip
    assert [secret_needed(c) for c in (n0, n1, w0, w1, m0, m1)] == [
        False,
        True,
        False,
        True,
        False,
        True,
    ]


def test_channel_repr_has_no_secret_field():
    """Decision 0062 r5 and 0044: no field can hold a secret."""
    for c in parse_channels([ntfy(auth=True), hook(auth=True), mail(user="u")], P):
        names = {f.name for f in dataclasses.fields(c)}
        assert not {n for n in names if "secret" in n or "token" in n or "pass" in n}
