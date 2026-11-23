# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import dataclasses
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from autohotfix.config._validate import build_config
from autohotfix.config.access import (
    health_for,
    host,
    is_paused,
    never_auto,
    pickup,
    units_for,
)
from autohotfix.config.model import (
    Apt,
    Health,
    Host,
    Pickup,
    Tree,
    Unit,
    Vhost,
    Web,
    Windows,
)

FIX = Path(__file__).parent / "fixtures"


def mk_unit(name, *urls):
    return Unit(name, Pickup("reload", None, None), None, tuple(Health(u, 200) for u in urls))


def mk_cfg(paused_until=None):
    h = Host(
        id="h1",
        addr="192.0.2.10",
        ssh_user="ops",
        sudo=True,
        os="debian",
        approved=True,
        paused_until=paused_until,
        windows=Windows((), (), "UTC"),
        reboot="never",
        reboot_group=None,
        hypervisor=None,
        apt=Apt(False, (), ()),
        trees=(
            Tree("/srv/app", "pip", "svc", ("b.service", "a.service"), "requirements.txt", True),
            Tree("/srv/other", "npm", "svc", ("c.service",), "package.json", True),
        ),
        units=(
            mk_unit("a.service", "http://a.example.lan/h"),
            mk_unit("b.service"),
            mk_unit("c.service", "http://c.example.lan/h"),
        ),
        web=(
            Web(
                "nginx",
                "nginx -t",
                "nginx -s reload",
                (
                    Vhost("app.example.lan", "https://app.example.lan/healthz", "/srv/app"),
                    Vhost("o.example.lan", "https://o.example.lan/healthz", "/srv/other"),
                    Vhost("free.example.lan", "https://free.example.lan/", None),
                ),
            ),
        ),
        low_risk_during_watch=False,
    )
    base = build_config(json.loads((FIX / "valid_min.json").read_text()))
    return dataclasses.replace(base, hosts=(h,))


def test_host_lookup_and_unknown():
    cfg = mk_cfg()
    assert host(cfg, "h1").id == "h1"
    with pytest.raises(LookupError, match="unknown host nope"):
        host(cfg, "nope")


def test_units_for_config_order_of_tree():
    cfg = mk_cfg()
    assert [u.name for u in units_for(cfg, "h1", "/srv/app")] == ["b.service", "a.service"]


def test_units_for_unknown_tree():
    with pytest.raises(LookupError):
        units_for(mk_cfg(), "h1", "/nope")


def test_pickup_and_unknown_unit():
    cfg = mk_cfg()
    assert pickup(cfg, "h1", "a.service").kind == "reload"
    with pytest.raises(LookupError):
        pickup(cfg, "h1", "zzz.service")


def test_health_for_merges_vhosts_of_its_trees():
    cfg = mk_cfg()
    got = health_for(cfg, "h1", "a.service")
    assert got == (
        Health("http://a.example.lan/h", 200),
        Health("https://app.example.lan/healthz", 200),
    )
    # unit with no own health still gets its tree's vhost health
    assert health_for(cfg, "h1", "b.service") == (Health("https://app.example.lan/healthz", 200),)
    assert health_for(cfg, "h1", "c.service")[-1] == Health("https://o.example.lan/healthz", 200)


def test_health_for_unknown_unit():
    with pytest.raises(LookupError):
        health_for(mk_cfg(), "h1", "zzz.service")


def test_never_auto_is_empty_frozenset():
    assert never_auto(mk_cfg()) == frozenset()
    assert isinstance(never_auto(mk_cfg()), frozenset)


def test_is_paused():
    t = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    cfg = mk_cfg(paused_until=t.isoformat())
    assert is_paused(cfg, "h1", t - timedelta(seconds=1))
    assert not is_paused(cfg, "h1", t)
    assert not is_paused(cfg, "h1", t + timedelta(hours=1))
    assert not is_paused(mk_cfg(), "h1", t)


def test_is_paused_offset_aware_compare():
    cfg = mk_cfg(paused_until="2026-06-01T05:00:00-07:00")  # 12:00 UTC
    assert is_paused(cfg, "h1", datetime(2026, 6, 1, 11, 59, tzinfo=UTC))
    assert not is_paused(cfg, "h1", datetime(2026, 6, 1, 12, 0, tzinfo=UTC))


def test_is_paused_naive_and_unknown():
    cfg = mk_cfg(paused_until="2026-06-01T12:00:00+00:00")
    with pytest.raises(ValueError):
        is_paused(cfg, "h1", datetime(2026, 6, 1, 1, 0))
    with pytest.raises(ValueError):  # naive rejected even when not paused
        is_paused(mk_cfg(), "h1", datetime(2026, 6, 1, 1, 0))
    with pytest.raises(LookupError):
        is_paused(cfg, "nope", datetime(2026, 6, 1, 1, 0, tzinfo=UTC))
