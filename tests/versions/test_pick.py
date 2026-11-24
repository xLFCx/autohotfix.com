# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
from datetime import UTC, datetime, timedelta

from autohotfix.registry import ReleaseInfo
from autohotfix.versions.pick import Pick, pick_target
from autohotfix.versions.scheme import NPM, PEP440

NOW = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)


def rel(v, age_h, yanked=False, published=True):
    t = NOW - timedelta(hours=age_h) if published else None
    return ReleaseInfo("examplepkg", v, t, yanked, True)


def test_full_case():
    rs = [
        rel("2.1.1", 240),
        rel("2.2.0", 2),
        rel("3.0.0", 240),
        rel("2.3.0rc1", 240),
        rel("2.2.1", 240, yanked=True),
        rel("2.0.0", 900),
        rel("2.4.0", 1, published=False),
    ]
    p = pick_target("2.1.0", rs, PEP440, NOW, 24)
    assert (p.target, p.major) == ("2.1.1", "3.0.0")
    assert p.newer_waiting == ("2.2.0", NOW - timedelta(hours=2) + timedelta(hours=24))


def test_only_young():
    p = pick_target("2.1.0", [rel("2.2.0", 2)], PEP440, NOW, 24)
    assert p.target is None and p.newer_waiting[0] == "2.2.0" and p.major is None


def test_exactly_at_floor_is_eligible():
    assert pick_target("1.0", [rel("1.1", 24)], PEP440, NOW, 24).target == "1.1"


def test_waiting_must_be_newer_than_target():
    p = pick_target("1.0", [rel("1.1", 5), rel("1.2", 100)], PEP440, NOW, 24)
    assert (p.target, p.newer_waiting) == ("1.2", None)


def test_up_to_date():
    p = pick_target("2.1.0", [rel("2.1.0", 99), rel("2.0.0", 99)], PEP440, NOW, 24)
    assert p == Pick(None, None, None, "up to date")


def test_npm_zero_minor_is_major():
    p = pick_target("0.4.1", [rel("0.5.0", 99)], NPM, NOW, 24)
    assert (p.target, p.major) == (None, "0.5.0")
    assert pick_target("0.4.1", [rel("0.4.2", 99)], NPM, NOW, 24).target == "0.4.2"


def test_npm_prerelease_skipped():
    p = pick_target("1.0.0", [rel("1.1.0-beta.1", 99), rel("1.0.1", 99)], NPM, NOW, 24)
    assert p.target == "1.0.1"


def test_unparseable_installed():
    p = pick_target("nonsense!", [rel("1.0", 99)], PEP440, NOW, 24)
    assert p == Pick(None, None, None, "installed version nonsense! does not parse")


def test_unparseable_release_skipped():
    assert pick_target("1.0", [rel("x!", 99), rel("1.1", 99)], PEP440, NOW, 24).target == "1.1"
