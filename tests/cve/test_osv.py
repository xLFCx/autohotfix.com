# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import copy
import json

import pytest

from autohotfix.cve import Vuln
from autohotfix.cve.osv import BATCH, ID_RE, PAGES, Osv, OsvFailed
from autohotfix.registry import FetchError, NotFound

BASE = "https://osv.example.test"
ID1 = "GHSA-aaaa-bbbb-cccc"
ID2 = "PYSEC-2099-1"


def detail(i, **kw):
    d = {"id": i, "aliases": [], "affected": []}
    d.update(kw)
    return d


class FakeOsv:
    """Recording fake Fetcher; `batch`/`query` are callables or fixed answers."""

    def __init__(self, batch=None, query=None, details=None):
        self.batch = batch
        self.query = query
        self.details = details or {}
        self.posts: list[tuple[str, dict]] = []
        self.gets: list[str] = []

    def post_json(self, url, body, timeout):
        self.posts.append((url, copy.deepcopy(body)))
        h = self.batch if url.endswith("/v1/querybatch") else self.query
        r = h(body) if callable(h) else h
        if isinstance(r, Exception):
            raise r
        return copy.deepcopy(r)

    def get_json(self, url, timeout):
        self.gets.append(url)
        r = self.details[url.rsplit("/", 1)[1]]
        if isinstance(r, Exception):
            raise r
        return copy.deepcopy(r)


def hits(*ids):
    return {"vulns": [{"id": i, "modified": "2099-01-01T00:00:00Z"} for i in ids]}


def test_query_body_has_only_ecosystem_name_version():
    """decision 0064 rule 3 (Review Focus 2): nothing but package + version leaves."""
    f = FakeOsv(
        batch=lambda b: {"results": [{**hits(ID1), "next_page_token": "t1"}, {}]},
        query={"vulns": [{"id": ID2}]},
        details={ID1: detail(ID1), ID2: detail(ID2)},
    )
    Osv(f, BASE).lookup("PyPI", [("examplelib", "1.0"), ("examplecore", "2.0")])
    assert [u for u, _ in f.posts] == [BASE + "/v1/querybatch", BASE + "/v1/query"]
    batch, page = f.posts[0][1], f.posts[1][1]
    assert set(batch) == {"queries"}
    for q in batch["queries"]:
        assert set(q) == {"package", "version"}
        assert set(q["package"]) == {"ecosystem", "name"}
    assert page == {
        "package": {"ecosystem": "PyPI", "name": "examplelib"},
        "version": "1.0",
        "page_token": "t1",
    }
    wire = " ".join(u + json.dumps(b) for u, b in f.posts) + " ".join(f.gets)
    for forbidden in ("web1.example", "/srv/", "/opt/", "tree"):
        assert forbidden not in wire
    assert f.gets == [BASE + "/v1/vulns/" + ID1, BASE + "/v1/vulns/" + ID2]


def test_1001_packages_two_batches():
    """decision 0064 rule 3: at most BATCH queries per request."""
    pkgs = [(f"examplelib{i}", "1.0") for i in range(BATCH + 1)]
    f = FakeOsv(batch=lambda b: {"results": [{} for _ in b["queries"]]})
    out = Osv(f, BASE).lookup("PyPI", pkgs)
    assert [len(b["queries"]) for _, b in f.posts] == [BATCH, 1]
    assert len(out) == BATCH + 1
    assert all(v == () for v in out.values())


def test_clean_package_maps_to_empty():
    f = FakeOsv(batch={"results": [{}, {"vulns": []}]})
    out = Osv(f, BASE).lookup("npm", [("left-pad-example", "1.0.0"), ("examplecore", "2.0.0")])
    assert out == {("left-pad-example", "1.0.0"): (), ("examplecore", "2.0.0"): ()}
    assert f.gets == []


def test_hit_returns_vuln_with_cve_alias():
    d = detail(ID1, aliases=["GHSA-xxxx-yyyy-zzzz", "CVE-2099-0001"])
    f = FakeOsv(batch={"results": [hits(ID1)]}, details={ID1: d})
    out = Osv(f, BASE).lookup("PyPI", [("examplelib", "1.0")])
    (v,) = out[("examplelib", "1.0")]
    assert v == Vuln(ID1, "CVE-2099-0001", d)
    assert v.label == f"{ID1} (CVE-2099-0001)"
    assert Vuln(ID2, None, {}).label == ID2
    hash(v)


def test_pagination_followed():
    pages = iter(
        [
            {"vulns": [{"id": ID2}], "next_page_token": "t2"},
            {"vulns": [{"id": "PYSEC-2099-2"}]},
        ]
    )
    f = FakeOsv(
        batch={"results": [{**hits(ID1), "next_page_token": "t1"}]},
        query=lambda b: next(pages),
        details={i: detail(i) for i in (ID1, ID2, "PYSEC-2099-2")},
    )
    out = Osv(f, BASE).lookup("PyPI", [("examplelib", "1.0")])
    assert [v.id for v in out[("examplelib", "1.0")]] == [ID1, ID2, "PYSEC-2099-2"]
    assert [b["page_token"] for _, b in f.posts[1:]] == ["t1", "t2"]


def test_pagination_ten_pages_including_batch_page_ok():
    """decision 0064 rule 3: 10 pages per package, the batch answer being page 1."""
    n = iter(range(PAGES - 1))

    def q(b):
        return {"vulns": [{"id": ID2}], **({"next_page_token": "t"} if next(n) < PAGES - 2 else {})}

    f = FakeOsv(
        batch={"results": [{**hits(ID1), "next_page_token": "t"}]},
        query=q,
        details={ID1: detail(ID1), ID2: detail(ID2)},
    )
    out = _lk(f)
    assert len(f.posts) == PAGES  # 1 batch + 9 follow-ups
    assert len(out[("examplelib", "1.0")]) == 2


def test_pagination_past_10_pages_fails():
    f = FakeOsv(
        batch={"results": [{**hits(ID1), "next_page_token": "t"}]},
        query={"vulns": [{"id": ID2}], "next_page_token": "t"},
        details={ID1: detail(ID1), ID2: detail(ID2)},
    )
    with pytest.raises(OsvFailed, match="pages"):
        Osv(f, BASE).lookup("PyPI", [("examplelib", "1.0")])
    assert len(f.posts) == PAGES  # batch + 9 follow-ups, then the 11th page is refused


def test_withdrawn_ignored():
    f = FakeOsv(
        batch={"results": [hits(ID1, ID2)]},
        details={ID1: detail(ID1, withdrawn="2099-02-01T00:00:00Z"), ID2: detail(ID2)},
    )
    out = Osv(f, BASE).lookup("PyPI", [("examplelib", "1.0")])
    assert [v.id for v in out[("examplelib", "1.0")]] == [ID2]


def test_detail_fetched_once_per_id_per_pass():
    f = FakeOsv(batch={"results": [hits(ID1)]}, details={ID1: detail(ID1)})
    osv = Osv(f, BASE)
    a = osv.lookup("PyPI", [("examplelib", "1.0")])
    b = osv.lookup("PyPI", [("examplelib", "1.0")])
    assert a == b
    assert f.gets == [BASE + "/v1/vulns/" + ID1]
    # a second Osv is a new pass: fetched again
    Osv(f, BASE).lookup("PyPI", [("examplelib", "1.0")])
    assert len(f.gets) == 2


def test_withdrawn_absent_or_none_keeps_the_entry():
    for d in (detail(ID1), detail(ID1, withdrawn=None)):
        f = FakeOsv(batch={"results": [hits(ID1)]}, details={ID1: d})
        assert [v.id for v in _lk(f)[("examplelib", "1.0")]] == [ID1]


def test_withdrawn_is_memoised_too():
    f = FakeOsv(
        batch={"results": [hits(ID1)]}, details={ID1: detail(ID1, withdrawn="2099-02-01T00:00:00Z")}
    )
    osv = Osv(f, BASE)
    osv.lookup("PyPI", [("examplelib", "1.0")])
    osv.lookup("PyPI", [("examplelib", "1.0")])
    assert len(f.gets) == 1


def _lk(f):
    return Osv(f, BASE).lookup("PyPI", [("examplelib", "1.0")])


GOOD_RESULTS = {"results": [hits(ID1)]}
SHAPES = {
    "results missing": (dict, None),
    "results not list": (lambda: {"results": {}}, None),
    "results too short": (lambda: {"results": []}, None),
    "results too long": (lambda: {"results": [{}, {}]}, None),
    "top level list": (list, None),
    "result not dict": (lambda: {"results": ["x"]}, None),
    "vulns not list": (lambda: {"results": [{"vulns": "x"}]}, None),
    "vuln stub not dict": (lambda: {"results": [{"vulns": ["x"]}]}, None),
    "stub id missing": (lambda: {"results": [{"vulns": [{}]}]}, None),
    "bad id chars": (lambda: {"results": [hits("a/../b")]}, None),
    "id too long": (lambda: {"results": [hits("A" * 65)]}, None),
    "id not str": (lambda: {"results": [{"vulns": [{"id": 5}]}]}, None),
    "token not str": (lambda: {"results": [{"next_page_token": 5}]}, None),
    "detail not dict": (lambda: GOOD_RESULTS, ["x"]),
    "detail id differs": (lambda: GOOD_RESULTS, detail(ID2)),
    "detail id missing": (lambda: GOOD_RESULTS, {"aliases": []}),
    "aliases not list": (lambda: GOOD_RESULTS, detail(ID1, aliases="CVE-2099-0001")),
    "alias not str": (lambda: GOOD_RESULTS, detail(ID1, aliases=[5])),
    **{
        f"withdrawn {w!r}": (lambda: GOOD_RESULTS, detail(ID1, withdrawn=w))
        for w in ("", 0, False, 1, True, {}, [], [0], 1.5)
    },
    "bad alias": (lambda: GOOD_RESULTS, detail(ID1, aliases=["CVE-2099 0001; rm"])),
}


@pytest.mark.parametrize("name", list(SHAPES))
def test_wrong_shape_is_osv_failed(name):
    """decision 0064 rule 5 / 0021: an unreadable answer is OsvFailed, never 'clean'."""
    batch, det = SHAPES[name]
    f = FakeOsv(batch=batch(), details={ID1: det} if det is not None else {})
    with pytest.raises(OsvFailed) as ei:
        _lk(f)
    assert ei.value.why


def test_query_page_wrong_shape_is_osv_failed():
    for bad in ({"vulns": "x"}, [], {"vulns": [{"id": "a b"}]}, {"next_page_token": 3}):
        f = FakeOsv(
            batch={"results": [{**hits(ID1), "next_page_token": "t"}]},
            query=bad,
            details={ID1: detail(ID1)},
        )
        with pytest.raises(OsvFailed):
            _lk(f)


@pytest.mark.parametrize("where", ["batch", "query", "detail"])
def test_fetch_error_is_osv_failed_with_reason_not_body(where):
    """decision 0064 rule 5: the reason names the failure, never a response body."""
    err = FetchError(BASE + "/x", "HTTP 503")
    secret = "BODYTEXT-should-not-appear"
    f = FakeOsv(
        batch=err if where == "batch" else {"results": [{**hits(ID1), "next_page_token": "t"}]},
        query=err,
        details={ID1: err if where == "detail" else detail(ID1)},
    )
    with pytest.raises(OsvFailed) as ei:
        _lk(f)
    assert "HTTP 503" in ei.value.why
    assert secret not in ei.value.why
    assert ei.value.__cause__ is err


def test_not_found_detail_is_osv_failed():
    f = FakeOsv(batch=GOOD_RESULTS, details={ID1: NotFound(BASE + "/v1/vulns/" + ID1)})
    with pytest.raises(OsvFailed, match="404"):
        _lk(f)


def test_id_re():
    for ok in (ID1, ID2, "CVE-2099-0001", "a.b_c:d-e"):
        assert ID_RE.fullmatch(ok)
    for bad in ("", "a b", "a/b", "a\n", "x" * 65, "é"):
        assert not ID_RE.fullmatch(bad)


def test_empty_input_makes_no_request():
    f = FakeOsv()
    assert Osv(f, BASE).lookup("PyPI", []) == {}
    assert f.posts == [] and f.gets == []


def test_failure_is_remembered_for_the_pass():
    """decisions 0064, 0021: after one failure the instance re-raises it with no request."""
    f = FakeOsv(batch=FetchError(BASE, "timed out"))
    o = Osv(f, BASE)
    with pytest.raises(OsvFailed) as first:
        o.lookup("PyPI", [("examplelib", "1.0")])
    with pytest.raises(OsvFailed) as second:
        o.lookup("PyPI", [("examplecore", "2.0")])
    assert len(f.posts) == 1 and f.gets == []
    assert second.value.why == first.value.why
    with pytest.raises(OsvFailed):
        Osv(f, BASE).lookup("PyPI", [("examplelib", "1.0")])
    assert len(f.posts) == 2


def test_detail_failure_is_remembered_for_the_pass():
    """decision 0064: a failing detail fetch also stops the pass's later lookups."""
    f = FakeOsv(batch={"results": [hits(ID1)]}, details={ID1: FetchError(BASE, "timed out")})
    o = Osv(f, BASE)
    with pytest.raises(OsvFailed) as first:
        o.lookup("PyPI", [("examplelib", "1.0")])
    with pytest.raises(OsvFailed) as second:
        o.lookup("PyPI", [("examplelib", "1.0")])
    assert (len(f.posts), len(f.gets)) == (1, 1) and second.value.why == first.value.why
