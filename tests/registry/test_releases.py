# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
from datetime import UTC, datetime

import pytest

from autohotfix.registry import FetchError, LookupFailed, NotFound, npm_releases, pypi_releases

PURL = "https://pypi.org/pypi/example-pkg/json"


class FakeFetcher:
    def __init__(self, body):
        self.body = body
        self.calls = []

    def get_json(self, url, timeout):
        self.calls.append(url)
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


def _file(t, yanked=False):
    return {"upload_time_iso_8601": t, "yanked": yanked}


def test_pypi_list():
    f = FakeFetcher(
        {
            "releases": {
                "1.0": [_file("2026-01-01T00:00:00Z"), _file("2026-01-02T00:00:00Z")],
                "1.1": [_file("2026-02-01T00:00:00Z", True), _file("2026-02-01T00:00:00Z")],
                "1.2": [_file("2026-03-01T00:00:00Z", True)],
                "1.3": [],
                "junk!": [_file("2026-03-01T00:00:00Z")],
            }
        }
    )
    got = {r.version: r for r in pypi_releases(f, "Example_Pkg")}
    assert f.calls == [PURL]
    assert set(got) == {"1.0", "1.1", "1.2"}
    assert got["1.0"].published_at == datetime(2026, 1, 2, tzinfo=UTC)
    assert [got[v].yanked for v in ("1.0", "1.1", "1.2")] == [False, False, True]
    assert all(r.exists for r in got.values())


@pytest.mark.parametrize("body", [{}, {"releases": []}, [], {"releases": {"1.0": [_file("x")]}}])
def test_pypi_wrong_shape(body):
    with pytest.raises(LookupFailed) as e:
        pypi_releases(FakeFetcher(body), "example-pkg")
    assert e.value.version == "*"


@pytest.mark.parametrize("err", [FetchError("u", "boom"), NotFound("u")])
def test_fetch_error_is_lookup_failed(err):
    with pytest.raises(LookupFailed):
        pypi_releases(FakeFetcher(err), "example-pkg")
    with pytest.raises(LookupFailed):
        npm_releases(FakeFetcher(err), "examplepkg")


@pytest.mark.parametrize("name", ["../x", "", "a/b"])
def test_bad_name_no_fetch(name):
    f = FakeFetcher({})
    with pytest.raises(LookupFailed):
        pypi_releases(f, name)
    with pytest.raises(LookupFailed):
        npm_releases(f, name)
    assert f.calls == []


def test_npm_list_and_scoped_url():
    f = FakeFetcher(
        {
            "versions": {"1.0.0": {}, "1.1.0": {"deprecated": "use 2"}, "bad": {}},
            "time": {"1.0.0": "2026-01-01T00:00:00Z", "1.1.0": "2026-02-01T00:00:00Z"},
        }
    )
    got = {r.version: r for r in npm_releases(f, "@scope/pkg")}
    assert f.calls == ["https://registry.npmjs.org/@scope%2Fpkg"]
    assert set(got) == {"1.0.0", "1.1.0"}
    assert (got["1.0.0"].yanked, got["1.1.0"].yanked) == (False, True)
    assert got["1.1.0"].published_at == datetime(2026, 2, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    "body", [{"time": {}}, {"versions": {}}, {"versions": {"1.0.0": 3}, "time": {}}]
)
def test_npm_wrong_shape(body):
    with pytest.raises(LookupFailed):
        npm_releases(FakeFetcher(body), "examplepkg")


def test_npm_version_without_a_time_entry_is_unpublished_not_a_failed_lookup():
    """Final review M1: one version missing from `time` gets published_at None (never a
    candidate); the rest of the package still resolves."""
    f = FakeFetcher(
        {
            "versions": {"1.0.0": {}, "1.1.0": {}},
            "time": {"1.0.0": "2026-01-01T00:00:00Z"},
        }
    )
    got = {r.version: r for r in npm_releases(f, "examplepkg")}
    assert got["1.0.0"].published_at == datetime(2026, 1, 1, tzinfo=UTC)
    assert got["1.1.0"].published_at is None


@pytest.mark.parametrize("bad", ["not a time", 3, None])
def test_npm_present_but_unparseable_time_still_fails_the_lookup(bad):
    f = FakeFetcher({"versions": {"1.0.0": {}}, "time": {"1.0.0": bad}})
    with pytest.raises(LookupFailed):
        npm_releases(f, "examplepkg")
