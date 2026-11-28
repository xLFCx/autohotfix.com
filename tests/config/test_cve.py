# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import pytest

from autohotfix.config._validate import Failure
from autohotfix.config.cve import parse_cve
from autohotfix.config.model import Cve

P = "$.global.cve"


def bad(node):
    with pytest.raises(Failure) as ei:
        parse_cve(node, P)
    return ei.value


def test_cve_defaults_when_absent():
    """Decision 0064 r2: a missing `cve` gives enabled=True and the public OSV url."""
    assert parse_cve(None, P) == Cve(True, "https://api.osv.dev")
    assert parse_cve({}, P) == Cve(True, "https://api.osv.dev")


def test_cve_disabled_loads():
    """Decision 0064 r2: the lane can be switched off and pointed at a mirror."""
    c = parse_cve({"enabled": False, "osv_url": "https://osv.example:8443/api"}, P)
    assert c == Cve(False, "https://osv.example:8443/api")


def test_osv_url_must_be_https():
    """Decision 0064 r2: the query goes over https only."""
    assert bad({"osv_url": "http://osv.example"}).json_path == f"{P}.osv_url"
    assert bad({"osv_url": "ftp://osv.example"}).json_path == f"{P}.osv_url"


@pytest.mark.parametrize(
    "url",
    [
        "https://osv.example/?a=1",
        "https://osv.example/x#frag",
        "https://user@osv.example",
        "https://osv.example/",
        "https://osv.example/api/",
    ],
)
def test_osv_url_query_userinfo_trailing_slash_fail(url):
    """Decision 0064 r2: no query, fragment, userinfo or trailing slash."""
    assert bad({"osv_url": url}).json_path == f"{P}.osv_url"


def test_cve_unknown_field_fails():
    """Decision 0064 r2: unknown fields are a Failure."""
    assert bad({"enable": True}).json_path == f"{P}.enable"


@pytest.mark.parametrize("value", [1, 0, "true", None])
def test_enabled_must_be_bool(value):
    """Decision 0064 r2: `enabled` is an exact boolean."""
    assert bad({"enabled": value}).json_path == f"{P}.enabled"
