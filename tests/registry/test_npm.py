# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import copy
from datetime import UTC, datetime

import pytest

from autohotfix.registry import (
    NPM_FETCH_MAX_BYTES,
    FetchError,
    LookupFailed,
    NotFound,
    ReleaseInfo,
    npm_release,
)

URL = "https://registry.npmjs.org/examplepkg"
SURL = "https://registry.npmjs.org/@scope%2Fexamplepkg"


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


def body():
    return {
        "name": "examplepkg",
        "versions": {"1.2.3": {"version": "1.2.3"}, "1.3.0": {"deprecated": "use 2"}},
        "time": {"1.2.3": "2026-11-20T10:00:00.500Z", "1.3.0": "2026-11-21T10:00:00.000Z"},
    }


def test_normal():
    f = FakeFetcher({URL: body()})
    r = npm_release(f, "examplepkg", "1.2.3")
    assert r == ReleaseInfo(
        "examplepkg", "1.2.3", datetime(2026, 11, 20, 10, 0, 0, 500000, tzinfo=UTC), False, True
    )
    assert f.calls == [(URL, 10.0)]


def test_deprecated_is_yanked():
    r = npm_release(FakeFetcher({URL: body()}), "examplepkg", "1.3.0")
    assert r.yanked and r.exists


def test_empty_deprecated_not_yanked():
    b = body()
    b["versions"]["1.2.3"]["deprecated"] = ""
    assert not npm_release(FakeFetcher({URL: b}), "examplepkg", "1.2.3").yanked


def test_missing_version():
    r = npm_release(FakeFetcher({URL: body()}), "examplepkg", "9.9.9")
    assert r == ReleaseInfo("examplepkg", "9.9.9", None, False, False)


def test_not_found():
    r = npm_release(FakeFetcher({URL: NotFound(URL)}), "examplepkg", "1.2.3")
    assert r.exists is False and r.published_at is None


def test_fetch_error():
    with pytest.raises(LookupFailed):
        npm_release(FakeFetcher({URL: FetchError(URL, "HTTP 500")}), "examplepkg", "1.2.3")


def test_scoped_url_encoded():
    f = FakeFetcher({SURL: body()})
    npm_release(f, "@scope/examplepkg", "1.2.3")
    assert f.calls[0][0] == SURL


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.update(versions=[]),
        lambda b: b["versions"].update({"1.2.3": "x"}),
        lambda b: b["versions"]["1.2.3"].update(deprecated=True),
        lambda b: b["versions"]["1.2.3"].update(deprecated=None),
        lambda b: b["time"].pop("1.2.3"),
        lambda b: b["time"].update({"1.2.3": 5}),
        lambda b: b["time"].update({"1.2.3": "not a time"}),
        lambda b: b["time"].update({"1.2.3": "2026-11-20T10:00:00"}),
        lambda b: b.pop("time"),
        lambda b: b.update(time=[]),
        lambda b: b.pop("versions"),
    ],
)
def test_malformed(mutate):
    b = body()
    mutate(b)
    with pytest.raises(LookupFailed):
        npm_release(FakeFetcher({URL: b}), "examplepkg", "1.2.3")


def test_body_not_object():
    with pytest.raises(LookupFailed):
        npm_release(FakeFetcher({URL: []}), "examplepkg", "1.2.3")


def test_missing_version_ignores_time_shape():
    b = body()
    b.pop("time")
    assert npm_release(FakeFetcher({URL: b}), "examplepkg", "9.9.9").exists is False


@pytest.mark.parametrize(
    "name", ["node_modules/examplepkg", "../x", "..", "@s/../x", "node_modules/@s", ""]
)
def test_lock_path_or_bad_name_is_lookupfailed_before_fetch(name):
    f = FakeFetcher({})
    with pytest.raises(LookupFailed):
        npm_release(f, name, "1.2.3")
    assert f.calls == []


def test_bad_version_before_fetch():
    f = FakeFetcher({})
    with pytest.raises(LookupFailed, match="invalid name or version"):
        npm_release(f, "examplepkg", "v1.2.3")
    assert f.calls == []


def test_max_bytes():
    assert NPM_FETCH_MAX_BYTES == 64_000_000
