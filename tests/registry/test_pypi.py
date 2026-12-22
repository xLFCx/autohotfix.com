# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import copy
import http.client
import io
import json
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import pytest

from autohotfix.registry import (
    FetchError,
    LookupFailed,
    NotFound,
    ReleaseInfo,
    UrllibFetcher,
    pypi_release,
)
from autohotfix.registry.fetch import _SameHostHttpsRedirect

FIX = Path(__file__).parent / "fixtures"
URL = "https://pypi.org/pypi/examplepkg/1.2.3/json"


class FakeFetcher:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def get_json(self, url, timeout):
        self.calls.append((url, timeout))
        r = self.responses[url]
        if isinstance(r, Exception):
            raise r
        return copy.deepcopy(r)


def load(name):
    return json.loads((FIX / name).read_text())


def good():
    return load("examplepkg-1.2.3.json")


def test_normal_release_latest_upload():
    """0002 (I4): the release counts as published when its NEWEST file was uploaded."""
    f = FakeFetcher({URL: good()})
    r = pypi_release(f, "examplepkg", "1.2.3")
    assert r == ReleaseInfo(
        name="examplepkg",
        version="1.2.3",
        published_at=datetime(2026, 11, 20, 10, 0, 0, 500000, tzinfo=UTC),
        yanked=False,
        exists=True,
    )
    assert f.calls == [(URL, 10.0)]


def test_file_added_to_an_old_release_resets_the_age():
    """0002 (I4): a wheel added an hour ago to a 400-day-old release is one hour old."""
    d = good()
    d["urls"][0]["upload_time_iso_8601"] = "2025-10-19T12:00:00Z"  # 400 days before
    d["urls"][1]["upload_time_iso_8601"] = "2026-11-23T11:00:00Z"  # 1 hour before
    r = pypi_release(FakeFetcher({URL: d}), "examplepkg", "1.2.3")
    assert r.published_at == datetime(2026, 11, 23, 11, 0, tzinfo=UTC)


def test_timeout_passed_through():
    f = FakeFetcher({URL: good()})
    pypi_release(f, "examplepkg", "1.2.3", timeout=3.5)
    assert f.calls[0][1] == 3.5


def test_yanked_info():
    u = "https://pypi.org/pypi/examplepkg/2.0.0/json"
    r = pypi_release(FakeFetcher({u: load("examplepkg-yanked-2.0.0.json")}), "examplepkg", "2.0.0")
    assert r.yanked and r.exists


def test_yanked_any_file():
    d = good()
    d["urls"][1]["yanked"] = True
    assert pypi_release(FakeFetcher({URL: d}), "examplepkg", "1.2.3").yanked is True


def test_404_means_not_exists():
    r = pypi_release(FakeFetcher({URL: NotFound(URL)}), "examplepkg", "1.2.3")
    assert r == ReleaseInfo("examplepkg", "1.2.3", None, False, False)


def test_fetch_error_is_lookup_failed():
    with pytest.raises(LookupFailed) as e:
        pypi_release(FakeFetcher({URL: FetchError(URL, "timed out")}), "examplepkg", "1.2.3")
    assert str(e.value).startswith("examplepkg==1.2.3: ")
    assert "timed out" in str(e.value)


def test_no_files():
    d = good()
    d["urls"] = []
    with pytest.raises(LookupFailed, match="no files"):
        pypi_release(FakeFetcher({URL: d}), "examplepkg", "1.2.3")


def test_only_urls_key():
    with pytest.raises(LookupFailed, match="examplepkg==1.2.3"):
        pypi_release(FakeFetcher({URL: {"urls": []}}), "examplepkg", "1.2.3")


@pytest.mark.parametrize(
    "body", [[], "x", 5, None, {"info": 3, "urls": []}, {"info": {}, "urls": 3}]
)
def test_garbage_shapes(body):
    with pytest.raises(LookupFailed, match="examplepkg==1.2.3"):
        pypi_release(FakeFetcher({URL: body}), "examplepkg", "1.2.3")


def _mut(fn):
    d = good()
    fn(d)
    return d


@pytest.mark.parametrize(
    "body",
    [
        _mut(lambda d: d["urls"][0].pop("upload_time_iso_8601")),
        _mut(lambda d: d["urls"][0].update(upload_time_iso_8601="2026-11-20T10:00:00")),
        _mut(lambda d: d["urls"][0].update(upload_time_iso_8601="garbage")),
        _mut(lambda d: d["urls"][0].update(upload_time_iso_8601=5)),
        _mut(lambda d: d["urls"].__setitem__(0, "notadict")),
        _mut(lambda d: d["info"].pop("version")),
        _mut(lambda d: d["info"].update(yanked="no")),
        _mut(lambda d: d["urls"][0].update(yanked="no")),
    ],
)
def test_bad_fields(body):
    with pytest.raises(LookupFailed, match="examplepkg==1.2.3"):
        pypi_release(FakeFetcher({URL: body}), "examplepkg", "1.2.3")


def test_offset_timestamp_accepted():
    d = good()
    d["urls"] = [{"upload_time_iso_8601": "2026-11-20T11:00:00+02:00", "yanked": False}]
    r = pypi_release(FakeFetcher({URL: d}), "examplepkg", "1.2.3")
    assert r.published_at == datetime(2026, 11, 20, 9, 0, tzinfo=UTC)


def test_different_version_refused():
    d = good()
    d["info"]["version"] = "1.2.4"
    with pytest.raises(LookupFailed, match="registry returned a different version"):
        pypi_release(FakeFetcher({URL: d}), "examplepkg", "1.2.3")


def test_equivalent_version_spelling_accepted():
    d = good()
    d["info"]["version"] = "1.2.3.0"
    assert pypi_release(FakeFetcher({URL: d}), "examplepkg", "1.2.3").exists


def test_invalid_inputs_rejected_before_fetch():
    f = FakeFetcher({})
    for n, v in [("bad name!", "1.0"), ("examplepkg", "not-a-version"), ("", "1.0")]:
        with pytest.raises(LookupFailed):
            pypi_release(f, n, v)
    assert f.calls == []


def test_url_is_quoted():
    u = "https://pypi.org/pypi/example-pkg/1.0%2B7/json"
    f = FakeFetcher({u: NotFound(u)})
    assert pypi_release(f, "example-pkg", "1.0+7").exists is False
    assert f.calls[0][0] == u


# ---- UrllibFetcher: urlopen monkeypatched, no network ----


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
        seen["req"] = req
        seen["timeout"] = timeout
        seen["kw"] = kw
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", fake)
    return seen


@pytest.mark.urllib
def test_urllib_ok(monkeypatch):
    seen = patch_open(monkeypatch, FakeResp(b'{"a": 1}'))
    assert UrllibFetcher().get_json(URL, 7.0) == {"a": 1}
    assert seen["timeout"] == 7.0
    assert seen["req"].full_url == URL
    assert seen["req"].get_header("User-agent") == "autohotfix"
    assert seen["req"].get_header("Accept") == "application/json"
    assert "context" not in seen["kw"]  # default TLS context


@pytest.mark.urllib
@pytest.mark.parametrize(
    "url", ["http://pypi.org/x", "file:///etc/passwd", "ftp://x/y", "pypi.org"]
)
def test_urllib_https_only(monkeypatch, url):
    seen = patch_open(monkeypatch, FakeResp(b"{}"))
    with pytest.raises(FetchError):
        UrllibFetcher().get_json(url, 5.0)
    assert "req" not in seen


@pytest.mark.urllib
def test_urllib_size_cap(monkeypatch):
    patch_open(monkeypatch, FakeResp(b"[" + b"1," * 50 + b"1]"))
    with pytest.raises(FetchError, match="response too large"):
        UrllibFetcher(max_bytes=100).get_json(URL, 5.0)


@pytest.mark.urllib
def test_urllib_exactly_cap_ok(monkeypatch):
    body = b'{"a": 1}'
    patch_open(monkeypatch, FakeResp(body))
    assert UrllibFetcher(max_bytes=len(body)).get_json(URL, 5.0) == {"a": 1}


def _http(code):
    return urllib.error.HTTPError(URL, code, "msg", {}, io.BytesIO(b""))


@pytest.mark.urllib
def test_urllib_404_is_notfound(monkeypatch):
    patch_open(monkeypatch, _http(404))
    with pytest.raises(NotFound):
        UrllibFetcher().get_json(URL, 5.0)


@pytest.mark.urllib
@pytest.mark.parametrize("code", [403, 429, 500, 503])
def test_urllib_other_http_is_fetcherror(monkeypatch, code):
    patch_open(monkeypatch, _http(code))
    with pytest.raises(FetchError) as e:
        UrllibFetcher().get_json(URL, 5.0)
    assert not isinstance(e.value, NotFound)


@pytest.mark.urllib
@pytest.mark.parametrize("exc", [TimeoutError("t"), urllib.error.URLError("dns"), OSError("x")])
def test_urllib_network_errors(monkeypatch, exc):
    patch_open(monkeypatch, exc)
    with pytest.raises(FetchError):
        UrllibFetcher().get_json(URL, 5.0)


@pytest.mark.urllib
@pytest.mark.parametrize("body", [b"<html>", b"", b"\xff\xfe", b"{'a': 1}"])
def test_urllib_garbage_body(monkeypatch, body):
    patch_open(monkeypatch, FakeResp(body))
    with pytest.raises(FetchError):
        UrllibFetcher().get_json(URL, 5.0)


def test_guard_fires():
    with pytest.raises(AssertionError, match="urlopen touched"):
        urllib.request.urlopen("https://example.invalid/")


@pytest.mark.urllib
def test_urllib_final_url_not_https_refused(monkeypatch):
    patch_open(monkeypatch, FakeResp(b"{}", url="http://pypi.org/x"))
    with pytest.raises(FetchError):
        UrllibFetcher().get_json(URL, 5.0)


@pytest.mark.urllib
def test_urllib_final_url_other_host_refused(monkeypatch):
    patch_open(monkeypatch, FakeResp(b"{}", url="https://evil.example/x"))
    with pytest.raises(FetchError):
        UrllibFetcher().get_json(URL, 5.0)


def _redirect(target):
    h = _SameHostHttpsRedirect()
    req = urllib.request.Request(URL)
    return h.redirect_request(req, io.BytesIO(b""), 302, "Found", {}, target)


def test_redirect_to_http_refused():
    with pytest.raises(FetchError):
        _redirect("http://pypi.org/pypi/examplepkg/1.2.3/json")


def test_redirect_other_host_refused():
    with pytest.raises(FetchError):
        _redirect("https://evil.example/pypi/examplepkg/1.2.3/json")


def test_redirect_same_host_https_followed():
    r = _redirect("https://pypi.org/pypi/examplepkg/1.2.3/json?x=1")
    assert r is not None and r.full_url.startswith("https://pypi.org/")


@pytest.mark.urllib
def test_urllib_recursion_bomb(monkeypatch):
    patch_open(monkeypatch, FakeResp(b"[" * 200000))
    with pytest.raises(FetchError):
        UrllibFetcher().get_json(URL, 5.0)


@pytest.mark.urllib
@pytest.mark.parametrize(
    "exc", [http.client.IncompleteRead(b"x"), http.client.BadStatusLine("junk")]
)
def test_urllib_http_exceptions(monkeypatch, exc):
    patch_open(monkeypatch, exc)
    with pytest.raises(FetchError):
        UrllibFetcher().get_json(URL, 5.0)
