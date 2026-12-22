# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import io
import json
import urllib.error
import urllib.request

import pytest

from autohotfix.registry import FetchError, NotFound, UrllibFetcher
from autohotfix.registry.fetch import _NoRedirect

URL = "https://api.example.test/v1/querybatch"


class FakeResp:
    def __init__(self, data: bytes, url: str = URL):
        self.url = url
        self.headers = {}
        self.buf = io.BytesIO(data)

    def geturl(self):
        return self.url

    def read(self, n=-1):
        return self.buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def patch_open(monkeypatch, result):
    seen = {}

    def fake(self, req, data=None, timeout=None, **kw):
        seen.update(req=req, timeout=timeout, handlers=[type(h) for h in self.handlers])
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", fake)
    return seen


@pytest.mark.urllib
def test_post_sends_json_body_and_headers(monkeypatch):
    """decision 0064 rule 3: the body is exactly the dict given, as JSON."""
    seen = patch_open(monkeypatch, FakeResp(b'{"results": []}'))
    out = UrllibFetcher().post_json(URL, {"queries": [{"version": "1"}]}, 7.0)
    assert out == {"results": []}
    req = seen["req"]
    assert req.get_method() == "POST"
    assert json.loads(req.data) == {"queries": [{"version": "1"}]}
    assert req.get_header("Content-type") == "application/json"
    assert req.get_header("User-agent") == "autohotfix"
    assert seen["timeout"] == 7.0


@pytest.mark.urllib
def test_post_uses_the_no_redirect_handler(monkeypatch):
    """decision 0004: a POST never follows a redirect."""
    seen = patch_open(monkeypatch, FakeResp(b"{}"))
    UrllibFetcher().post_json(URL, {}, 5.0)
    assert _NoRedirect in seen["handlers"]


def test_post_refuses_redirect():
    """decision 0004: urllib would turn a 30x POST into a GET; refuse instead."""
    h = _NoRedirect()
    req = urllib.request.Request(URL, data=b"{}", method="POST")
    for code in (301, 302, 303, 307, 308):
        with pytest.raises(FetchError, match="refusing redirect on POST"):
            h.redirect_request(req, None, code, "x", {}, "https://api.example.test/other")


@pytest.mark.urllib
@pytest.mark.parametrize("url", ["http://api.example.test/x", "file:///etc/passwd", "x"])
def test_post_refuses_http(monkeypatch, url):
    seen = patch_open(monkeypatch, FakeResp(b"{}"))
    with pytest.raises(FetchError, match="non-https"):
        UrllibFetcher().post_json(url, {}, 5.0)
    assert "req" not in seen


@pytest.mark.urllib
def test_post_size_cap(monkeypatch):
    patch_open(monkeypatch, FakeResp(b"[" + b"1," * 50 + b"1]"))
    with pytest.raises(FetchError, match="too large"):
        UrllibFetcher(max_bytes=20).post_json(URL, {}, 5.0)


@pytest.mark.urllib
def test_post_http_errors_and_garbage(monkeypatch):
    err = urllib.error.HTTPError(URL, 500, "x", {}, None)  # type: ignore[arg-type]
    patch_open(monkeypatch, err)
    with pytest.raises(FetchError, match="HTTP 500"):
        UrllibFetcher().post_json(URL, {}, 5.0)
    err = urllib.error.HTTPError(URL, 404, "x", {}, None)  # type: ignore[arg-type]
    patch_open(monkeypatch, err)
    with pytest.raises(NotFound):
        UrllibFetcher().post_json(URL, {}, 5.0)
    patch_open(monkeypatch, FakeResp(b"<html>"))
    with pytest.raises(FetchError, match="not JSON"):
        UrllibFetcher().post_json(URL, {}, 5.0)


@pytest.mark.urllib
def test_post_final_url_other_host_refused(monkeypatch):
    patch_open(monkeypatch, FakeResp(b"{}", url="https://evil.example/x"))
    with pytest.raises(FetchError):
        UrllibFetcher().post_json(URL, {}, 5.0)
