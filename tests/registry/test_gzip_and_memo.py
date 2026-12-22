# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""0004 (amended 2026-12-22): gzip with the cap on the decompressed document, and one download
per registry document and run."""

import copy
import gzip
import io
import json
import urllib.request

import pytest

from autohotfix.registry import (
    FetchError,
    LookupFailed,
    MemoFetcher,
    UrllibFetcher,
    fresh,
    npm_release,
    npm_releases,
    pypi_release,
    pypi_releases,
)

URL = "https://registry.npmjs.org/examplepkg"
PROJECT = "https://pypi.org/pypi/examplepkg/json"
RELEASE = "https://pypi.org/pypi/examplepkg/1.0/json"
AT = "2026-11-20T10:00:00.000Z"


class Resp:
    def __init__(self, data, coding=None):
        self.buf = io.BytesIO(data)
        self.headers = {} if coding is None else {"Content-Encoding": coding}

    def geturl(self):
        return URL

    def read(self, n=-1):
        return self.buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def get(monkeypatch, resp, cap=1000):
    seen = []
    monkeypatch.setattr(
        urllib.request.OpenerDirector, "open", lambda self, req, **kw: seen.append(req) or resp
    )
    return UrllibFetcher(max_bytes=cap).get_json(URL, 5.0), seen[0]


@pytest.mark.urllib
@pytest.mark.parametrize("coding", ["gzip", "GZIP", "x-gzip"])
def test_gzip_is_asked_for_and_read(monkeypatch, coding):
    out, req = get(monkeypatch, Resp(gzip.compress(b'{"a": 1}'), coding))
    assert out == {"a": 1}
    assert req.get_header("Accept-encoding") == "gzip"


@pytest.mark.urllib
def test_plain_answer_is_still_read(monkeypatch):
    assert get(monkeypatch, Resp(b'{"a": 1}'))[0] == {"a": 1}
    assert get(monkeypatch, Resp(b'{"a": 1}', "identity"))[0] == {"a": 1}


@pytest.mark.urllib
def test_cap_is_on_the_decompressed_size(monkeypatch):
    body = json.dumps("a" * 998).encode()  # 1000 bytes: exactly the cap
    assert get(monkeypatch, Resp(gzip.compress(body), "gzip"))[0] == "a" * 998
    bomb = gzip.compress(json.dumps("a" * 999).encode())
    assert len(bomb) < 100
    with pytest.raises(FetchError, match="response too large"):
        get(monkeypatch, Resp(bomb, "gzip"))


@pytest.mark.urllib
def test_damaged_short_or_unknown_encoding_is_a_failed_fetch(monkeypatch):
    whole = gzip.compress(b'{"a": 1}')
    for data in (whole[:-4], whole[:12], b"junk", whole[:-8] + b"\0" * 8, b'{"a": 1}'):
        with pytest.raises(FetchError, match="bad gzip body"):
            get(monkeypatch, Resp(data, "gzip"))
    with pytest.raises(FetchError, match="unexpected content encoding 'br'"):
        get(monkeypatch, Resp(b'{"a": 1}', "br"))


class Fake:
    def __init__(self, docs):
        self.docs = docs
        self.calls = []

    def get_json(self, url, timeout):
        self.calls.append(url)
        r = self.docs[url]
        if isinstance(r, Exception):
            raise r
        return copy.deepcopy(r)


def npm_doc():
    return {"readme": "x" * 1000, "time": {"1.0.0": AT, "1.1.0": AT},
            "versions": {"1.0.0": {"dist": {"x": 1}}, "1.1.0": {"deprecated": "no"}}}  # fmt: skip


def file(**kw):
    return {"upload_time_iso_8601": AT, "yanked": False, "digests": {"sha256": "a" * 64}} | kw


def test_npm_document_is_fetched_once_for_the_list_and_every_version():
    f = Fake({URL: npm_doc()})
    m = MemoFetcher(f)
    plain = Fake({URL: npm_doc()})
    for _ in range(2):
        assert npm_releases(m, "examplepkg") == npm_releases(plain, "examplepkg")
        for v in ("1.0.0", "1.1.0", "9.9.9"):
            assert npm_release(m, "examplepkg", v) == npm_release(plain, "examplepkg", v)
    assert f.calls == [URL]
    assert "x" * 1000 not in str(m.kept) and "dist" not in str(m.kept)  # only what is read


def test_pypi_documents_are_fetched_once_each():
    info = {"version": "1.0", "yanked": False, "description": "x" * 1000}
    docs = {PROJECT: {"info": info, "releases": {"1.0": [file()]}},
            RELEASE: {"info": info, "urls": [file()]}}  # fmt: skip
    f = Fake(docs)
    m = MemoFetcher(f)
    for _ in range(2):
        assert pypi_releases(m, "examplepkg") == pypi_releases(Fake(docs), "examplepkg")
        got = pypi_release(m, "examplepkg", "1.0")
        assert got.exists and got.sha256 == frozenset({"a" * 64})
    assert f.calls == [PROJECT, RELEASE]
    assert "x" * 1000 not in str(m.kept)


def test_a_failed_fetch_is_not_kept():
    f = Fake({URL: FetchError(URL, "HTTP 503")})
    m = MemoFetcher(f)
    with pytest.raises(LookupFailed):
        npm_releases(m, "examplepkg")
    f.docs[URL] = npm_doc()
    assert len(npm_releases(m, "examplepkg")) == 2
    assert f.calls == [URL, URL]


@pytest.mark.parametrize("bad", [[], {"versions": []}, {"versions": {"1.0.0": 5}, "time": {}}])
def test_a_document_of_the_wrong_shape_is_still_refused_from_the_memo(bad):
    m = MemoFetcher(Fake({URL: bad}))
    for _ in range(2):
        with pytest.raises(LookupFailed):
            npm_releases(m, "examplepkg")


def test_fresh_forgets_and_leaves_other_fetchers_alone():
    f = Fake({URL: npm_doc()})
    m = MemoFetcher(f)
    npm_releases(m, "examplepkg")
    npm_releases(fresh(m), "examplepkg")
    assert f.calls == [URL, URL]
    assert fresh(f) is f
