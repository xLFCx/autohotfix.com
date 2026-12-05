# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
from pathlib import Path

import pytest

from autohotfix.versions.dpkg import DpkgVersion, DpkgVersionError
from autohotfix.versions.scheme import DPKG

P = DpkgVersion.parse


@pytest.mark.parametrize(
    ("lo", "hi"),
    [
        ("1.0~rc1", "1.0"),
        ("1.0", "1.0-1"),
        ("9.9", "1:0.1"),
        ("2.30-1", "2.30-1+deb12u1"),
        ("3.0.15-1~deb12u1", "3.0.15-1"),
        ("1.0a", "1.0b"),
        ("1.0", "1.0.0"),
        ("0~", "0"),
        ("1.0~~", "1.0~"),
        ("1.0~", "1.0"),
        ("1.9", "1.10"),
        ("1.0+b1", "1.0+b2"),
        ("1.0a", "1.0+"),
        ("0:9", "1:0"),
    ],
)
def test_order(lo, hi):
    a, b = P(lo), P(hi)
    assert a < b and b > a and a <= b and b >= a and a != b
    assert not b < a and not a > b


def test_epoch_zero_is_equal_and_hashes_equal():
    assert P("1.0") == P("0:1.0")
    assert hash(P("1.0")) == hash(P("0:1.0"))
    assert len({P("1.0"), P("0:1.0")}) == 1


def test_str_roundtrip_and_repr():
    assert str(P("1:2.3-4")) == "1:2.3-4"
    assert "1:2.3-4" in repr(P("1:2.3-4"))


def test_revision_is_after_last_hyphen():
    assert P("1.0-2-3") > P("1.0-2-2")
    assert P("1.0-2-3") > P("1.0-2")


@pytest.mark.parametrize("bad", ["", "1:", "a:1", "1.0 x", "1.0-", "-1", "1.0\n", "1:-1", "-1:2"])
def test_parse_rejects(bad):
    with pytest.raises(DpkgVersionError):
        P(bad)


def test_error_is_valueerror_and_non_str():
    assert issubclass(DpkgVersionError, ValueError)
    with pytest.raises(DpkgVersionError):
        P(1)  # type: ignore[arg-type]


def test_not_equal_to_other_types():
    assert P("1.0") != "1.0"
    with pytest.raises(TypeError):
        _ = P("1.0") < "1.0"  # type: ignore[operator]


def test_scheme():
    assert DPKG.name == "dpkg"
    assert DPKG.parse("1.0") == P("1.0")
    assert DPKG.is_major_bump(P("1.0"), P("2.0")) is False
    assert DPKG.is_prerelease(P("1.0~rc1")) is False
    assert DPKG.normalize_name("Libssl3") == "libssl3"
    assert DPKG.normalize_name("g++-12") == "g++-12"
    for bad in ["", "a", "-x", "bad name", "lib/ssl"]:
        with pytest.raises(ValueError):
            DPKG.normalize_name(bad)


def test_dpkg_equal_spellings_are_equal_and_hash_equal():
    for a, b in [("1.0", "1.0-0"), ("1.00", "1.0"), ("1.0", "0:1.0-00"), ("1.01-2", "1.1-02")]:
        assert P(a) == P(b) and hash(P(a)) == hash(P(b))
        assert not P(a) < P(b) and not P(a) > P(b)
    assert P("1.0") != P("1.0-1")
    assert str(P("1.00")) == "1.00"


def test_huge_digit_runs_compare_without_int():
    a, b = P("1" * 5000), P("1" * 5001)
    assert a < b and b > a and a != b
    assert P("1" + "0" * 5000) > P("9" * 5000)
    assert P("0" * 6000 + "7") == P("7")


def _golden_rows():
    path = Path(__file__).parent / "fixtures" / "dpkg_pairs.tsv"
    return [ln.split("\t") for ln in path.read_text().splitlines() if ln]


def test_golden_fixture_is_substantial():
    rows = _golden_rows()
    assert len(rows) >= 400 and {r[2] for r in rows} == {"lt", "eq", "gt"}


@pytest.mark.parametrize(("a", "b", "rel"), _golden_rows())
def test_matches_dpkg_compare_versions(a, b, rel):
    # Fixture recorded with `dpkg --compare-versions a lt|eq b`; dpkg is not called here.
    x, y = P(a), P(b)
    assert (x < y) is (rel == "lt")
    assert (x > y) is (rel == "gt")
    assert (x == y) is (rel == "eq")
    if rel == "eq":
        assert hash(x) == hash(y)


@pytest.mark.parametrize(
    ("lo", "hi"),
    [("1.0a", "1.1"), ("0.0", "1.0"), ("1.0.0", "1.01"), ("1.0-0a", "1.0-1"), ("0a", "1.0")],
)
def test_zero_digit_runs_do_not_vanish(lo, hi):
    assert P(lo) < P(hi)


def test_zero_runs_keep_alternation():
    assert P("1.0-a") != P("1.0-0a")
    assert P("1.0-.") != P("1.0-0.0")
    assert P("1.0-0") == P("1.0") and P("1.0-00") == P("1.0")
