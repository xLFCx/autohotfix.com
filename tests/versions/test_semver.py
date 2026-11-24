# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import itertools

import pytest

from autohotfix.versions.pep440 import InvalidVersion
from autohotfix.versions.scheme import NPM
from autohotfix.versions.semver import SemVer, is_major_bump, npm_normalize

P = SemVer.parse


def test_precedence_chain():
    chain = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0"]
    vs = [P(s) for s in chain]
    for a, b in itertools.pairwise(vs):
        assert a < b and b > a and a != b and a <= b and b >= a


def test_numeric_prerelease_ids_below_alphanumeric_and_numeric_order():
    assert P("1.0.0-2") < P("1.0.0-10") < P("1.0.0-a")
    assert P("1.0.0-beta.2") < P("1.0.0-beta.11")


def test_build_metadata_ignored():
    assert P("1.0.0+a") == P("1.0.0+b")
    assert hash(P("1.0.0+a")) == hash(P("1.0.0+b"))
    assert not P("1.0.0+a") < P("1.0.0+b")


@pytest.mark.parametrize(
    "s",
    [
        "01.0.0",
        "1.02.0",
        "1.0.00",
        "v1.0.0",
        "1.0",
        "1",
        "1.0.0.0",
        "",
        " 1.0.0",
        "1.0.0-",
        "1.0.0-01",
        "1.0.0-a..b",
        "1.0.0+",
        "1.0.0-a_b",
        "1.0.0\n",
        "12345678901234567.0.0",
        "1.0.0-12345678901234567",
        "１.0.0",
    ],
)
def test_rejects(s):
    with pytest.raises(InvalidVersion):
        P(s)


def test_rejects_non_string():
    with pytest.raises(InvalidVersion):
        P(None)  # type: ignore[arg-type]


def test_accepts_edges():
    assert P("0.0.0") < P("0.0.1")
    assert P("1.0.0-0") < P("1.0.0-0a")
    assert P("1.0.0-x-y.0a+001") < P("1.0.0")
    assert str(P("1.2.3-rc.1+b")) == "1.2.3-rc.1+b"
    assert P("9999999999999999.0.0").major == 9999999999999999


@pytest.mark.parametrize(
    "old,new,expected",
    [
        ("1.9.9", "2.0.0", True),
        ("0.1.0", "0.2.0", True),
        ("0.0.3", "0.0.4", True),
        ("0.1.0", "0.1.5", False),
        ("1.0.0", "1.1.0", False),
        ("1.0.0", "1.0.1", False),
        ("0.0.3", "0.0.3", False),
        ("0.9.0", "1.0.0", True),
        ("0.0.3", "0.1.0", True),
    ],
)
def test_major_bump(old, new, expected):
    assert is_major_bump(P(old), P(new)) is expected


@pytest.mark.parametrize(
    "name",
    [
        "x",
        "@scope/x",
        "a.b_c~d-e",
        "node_modules/a",
        "node_modules/@s/b",
        "node_modules/a/node_modules/@s/b",
        "node_modules/a/node_modules/b/node_modules/c",
    ],
)
def test_normalize_accepts_unchanged(name):
    assert npm_normalize(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "",
        "../x",
        "..",
        ".",
        ".bin",
        "_x",
        "node_modules/",
        "node_modules",
        "node_modules/..",
        "node_modules/.",
        "node_modules/.bin",
        "node_modules/_x",
        "@s/../x",
        "@s",
        "@s/",
        "@/x",
        "@s/x/y",
        "@s/.x",
        "@.s/x",
        "node_modules/@s",
        "node_modules/@s/",
        "node_modules/a/",
        "node_modules//a",
        "/node_modules/a",
        "node_modules/a/b",
        "a/b",
        "a b",
        "a\n",
        "node_modules/a/node_modules",
        "x" * 215,
        "node_modules/a/..",
        "é",
        None,
    ],
)
def test_normalize_rejects(name):
    with pytest.raises(ValueError):
        npm_normalize(name)


def test_normalize_length_bound():
    assert npm_normalize("x" * 214) == "x" * 214


def test_scheme_wiring():
    assert NPM.name == "semver"
    assert NPM.parse("1.2.3") == P("1.2.3")
    assert NPM.is_major_bump is is_major_bump
    assert NPM.normalize_name is npm_normalize
