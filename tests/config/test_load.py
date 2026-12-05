# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import copy
import dataclasses
import json
from pathlib import Path

import pytest

from autohotfix.config.load import ConfigError, load_config, parse_pickup
from autohotfix.config.model import Breaker, Pickup

FIX = Path(__file__).parent / "fixtures"


def base() -> dict:
    return json.loads((FIX / "valid_min.json").read_text())


def full() -> dict:
    return json.loads((FIX / "valid_full.json").read_text())


def write(tmp_path: Path, data) -> Path:
    p = tmp_path / "config.json"
    p.write_text(data if isinstance(data, str) else json.dumps(data))
    p.chmod(0o600)  # load_config refuses group/other-accessible files
    return p


def err(tmp_path: Path, data) -> ConfigError:
    with pytest.raises(ConfigError) as ei:
        load_config(write(tmp_path, data))
    return ei.value


def host_with(**kw) -> dict:
    d = base()
    d["hosts"][0].update(kw)
    return d


def test_valid_min_loads(tmp_path):
    cfg = load_config(write(tmp_path, base()))
    assert cfg.schema == 1
    assert cfg.global_.min_release_age_h == 24
    assert cfg.global_.breaker == Breaker(2, 24)
    assert cfg.global_.snapshot_retention_h == 24
    assert cfg.global_.reboot_parallel == 1
    assert cfg.global_.notify == ()
    h = cfg.hosts[0]
    assert (h.sudo, h.approved, h.paused_until, h.reboot, h.reboot_group) == (
        False,
        False,
        None,
        "ask",
        None,
    )
    assert h.hypervisor is None
    assert (h.apt.enabled, h.apt.exclude, h.apt.origins_off) == (True, (), ())
    assert (h.trees, h.units, h.web) == ((), (), ())
    assert h.low_risk_during_watch is False  # launch review B7 (ruling R2): off by default
    assert (h.windows.deploy, h.windows.reboot) == ((), ())


def test_valid_full_loads(tmp_path):
    cfg = load_config(write(tmp_path, full()))
    h = cfg.hosts[0]
    pk = {u.name: u.pickup for u in h.units}
    assert pk["app-web.service"] == Pickup("graceful", "apachectl graceful", None)
    assert pk["app-worker.service"] == Pickup("drain", None, 300)
    assert cfg.global_.reboot_parallel == 2
    assert h.windows.deploy == (("02:00", "06:00"), ("22:00", "01:00"))
    assert h.hypervisor.guest_type == "lxc"
    assert h.trees[1].enabled is False
    assert h.units[0].health[0].expect == 204
    assert h.web[0].vhosts[1].tree is None
    assert h.low_risk_during_watch is False
    with pytest.raises(dataclasses.FrozenInstanceError):
        h.sudo = False  # frozen


def test_missing_file_refuses(tmp_path):
    with pytest.raises(ConfigError) as ei:
        load_config(tmp_path / "nope.json")
    assert ei.value.json_path == "$"


def test_truncated_json_refuses(tmp_path):
    p = write(tmp_path, '{"schema": 1, "hos')
    with pytest.raises(ConfigError) as ei:
        load_config(p)
    assert str(ei.value).startswith(str(p))
    assert "not valid JSON" in str(ei.value)
    assert ei.value.json_path == "$"


def test_error_str_and_attrs(tmp_path):
    d = base()
    d["schema"] = 2
    e = err(tmp_path, d)
    assert (e.json_path, e.problem) == (
        "$.schema",
        "unsupported schema 2 (this build reads schema 1)",
    )
    assert e.file == str(tmp_path / "config.json")
    assert str(e) == f"{e.file}: $.schema: {e.problem}"


def test_wrong_schema_refuses(tmp_path):
    d = base()
    d["schema"] = 2
    e = err(tmp_path, d)
    assert "$.schema" in str(e) and "unsupported schema 2" in str(e)


def test_top_level_not_object(tmp_path):
    assert err(tmp_path, "[]").json_path == "$"


def test_missing_required(tmp_path):
    for key in ("schema", "version", "approved_by", "approved_at", "hosts"):
        d = base()
        del d[key]
        e = err(tmp_path, d)
        assert key in e.problem and e.json_path == "$"
    d = base()
    del d["hosts"][0]["windows"]["tz"]
    assert err(tmp_path, d).json_path == "$.hosts[0].windows"


def test_shape_before_content(tmp_path):
    d = base()
    d["hosts"] = "web1"
    e = err(tmp_path, d)
    assert e.json_path == "$.hosts" and "expected list" in e.problem


@pytest.mark.parametrize(
    "path,value,jp",
    [
        ("version", "1", "$.version"),
        ("version", True, "$.version"),
        ("global", [], "$.global"),
        ("hosts", [1], "$.hosts[0]"),
    ],
)
def test_top_level_types(tmp_path, path, value, jp):
    d = base()
    d[path] = value
    assert err(tmp_path, d).json_path == jp


def test_bad_pickup_names_path(tmp_path):
    d = host_with(units=[{"name": "a.service", "pickup": "bounce"}])
    assert err(tmp_path, d).json_path == "$.hosts[0].units[0].pickup"


def test_unit_ports_optional_and_loaded(tmp_path):
    d = host_with(units=[{"name": "a.service", "pickup": "reload", "ports": [8080, 443]}])
    e = host_with(units=[{"name": "a.service", "pickup": "reload", "ports": []}])
    f = host_with(units=[{"name": "a.service", "pickup": "reload"}])
    assert load_config(write(tmp_path, d)).hosts[0].units[0].ports == (8080, 443)
    assert load_config(write(tmp_path, e)).hosts[0].units[0].ports == ()
    assert load_config(write(tmp_path, f)).hosts[0].units[0].ports is None


@pytest.mark.parametrize(
    "bad", [[0], ["80"], [80, 80], [65536], [True], [1.5], "80", {"a": 1}, [-1]]
)
def test_unit_ports_wrong_shape_names_path(tmp_path, bad):
    d = host_with(units=[{"name": "a.service", "pickup": "reload", "ports": bad}])
    assert err(tmp_path, d).json_path == "$.hosts[0].units[0].ports"


@pytest.mark.parametrize("bad", ["drain:0", "drain:x", "drain:", "drain:-5", "drain:1.5"])
def test_drain_needs_positive_secs(tmp_path, bad):
    d = host_with(units=[{"name": "a.service", "pickup": bad}])
    assert err(tmp_path, d).json_path == "$.hosts[0].units[0].pickup"
    with pytest.raises(ValueError):
        parse_pickup(bad)


def test_parse_pickup_grammar():
    assert parse_pickup("reload") == Pickup("reload", None, None)
    assert parse_pickup("never") == Pickup("never", None, None)
    assert parse_pickup("restart") == Pickup("restart", None, None)
    assert parse_pickup("drain:5") == Pickup("drain", None, 5)
    for bad in ("graceful:", "graceful:  ", "graceful", "Reload", "reload now", ""):
        with pytest.raises(ValueError):
            parse_pickup(bad)


def test_duplicate_host_addr_refuses(tmp_path):
    d = base()
    h2 = copy.deepcopy(d["hosts"][0])
    h2["id"] = "web2"
    d["hosts"].append(h2)
    e = err(tmp_path, d)
    assert e.json_path == "$.hosts[1].addr" and "duplicate" in e.problem


def test_duplicate_host_id_refuses(tmp_path):
    d = base()
    h2 = copy.deepcopy(d["hosts"][0])
    h2["addr"] = "192.0.2.99"
    d["hosts"].append(h2)
    e = err(tmp_path, d)
    assert e.json_path == "$.hosts[1].id" and "duplicate" in e.problem


def test_duplicate_unit_name_refuses(tmp_path):
    u = {"name": "a.service", "pickup": "reload"}
    e = err(tmp_path, host_with(units=[u, dict(u)]))
    assert e.json_path == "$.hosts[0].units[1].name"


def test_duplicate_tree_path_and_vhost_name_refuse(tmp_path):
    t = {"path": "/srv/a", "kind": "pip", "owner": "o", "manifest": "r.txt"}
    assert err(tmp_path, host_with(trees=[t, dict(t)])).json_path == "$.hosts[0].trees[1].path"
    v = {"name": "x.example.lan", "health": "https://x.example.lan/"}
    w = {
        "server": "nginx",
        "configtest": "nginx -t",
        "reload": "nginx -s reload",
        "vhosts": [v, dict(v)],
    }
    assert err(tmp_path, host_with(web=[w])).json_path == "$.hosts[0].web[0].vhosts[1].name"


def test_tree_unit_must_exist(tmp_path):
    t = {
        "path": "/srv/a",
        "kind": "pip",
        "owner": "o",
        "manifest": "r.txt",
        "units": ["ghost.service"],
    }
    e = err(tmp_path, host_with(trees=[t]))
    assert e.json_path == "$.hosts[0].trees[0].units[0]"


@pytest.mark.parametrize(
    "win",
    [["25:00", "04:00"], ["01:00", "01:00"], ["1:00", "02:00"], ["01:00", "24:00"], ["01:00"]],
)
def test_bad_window(tmp_path, win):
    d = base()
    d["hosts"][0]["windows"]["deploy"] = [win]
    assert err(tmp_path, d).json_path.startswith("$.hosts[0].windows.deploy[0]")


def test_empty_window_message_and_midnight_ok(tmp_path):
    d = base()
    d["hosts"][0]["windows"]["reboot"] = [["01:00", "01:00"]]
    assert "empty window" in err(tmp_path, d).problem
    d["hosts"][0]["windows"]["reboot"] = [["23:00", "01:00"]]
    assert load_config(write(tmp_path, d)).hosts[0].windows.reboot == (("23:00", "01:00"),)


def test_unknown_tz_refuses(tmp_path):
    d = base()
    d["hosts"][0]["windows"]["tz"] = "Mars/Base"
    assert err(tmp_path, d).json_path == "$.hosts[0].windows.tz"


@pytest.mark.parametrize("n,ok", [(0, False), (1, True), (4, True), (5, False)])
def test_reboot_parallel_bounds(tmp_path, n, ok):
    d = base()
    d["global"] = {"reboot_parallel": n}
    if ok:
        assert load_config(write(tmp_path, d)).global_.reboot_parallel == n
    else:
        assert err(tmp_path, d).json_path == "$.global.reboot_parallel"


def _inject(d: dict, where: str):
    node = d
    for part in where.split("."):
        if part:
            node = node[int(part) if part.isdigit() else part]
    node["typo_key"] = 1


@pytest.mark.parametrize(
    "where",
    [
        "",
        "global",
        "global.breaker",
        "hosts.0",
        "hosts.0.windows",
        "hosts.0.hypervisor",
        "hosts.0.apt",
        "hosts.0.trees.0",
        "hosts.0.units.0",
        "hosts.0.units.0.health.0",
        "hosts.0.web.0",
        "hosts.0.web.0.vhosts.0",
    ],
)
def test_unknown_key_refuses(tmp_path, where):
    d = full()
    _inject(d, where)
    e = err(tmp_path, d)
    assert "typo_key" in str(e) and "unknown key" in e.problem


def test_notify_entries_are_typed_channels(tmp_path):
    """Decision 0062: global.notify entries are typed channels, not free-form objects."""
    d = base()
    d["global"] = {"notify": [{"anything": [1, 2]}]}
    assert err(tmp_path, d).json_path == "$.global.notify[0].anything"
    d["global"] = {"notify": ["ntfy"]}
    assert err(tmp_path, d).json_path == "$.global.notify[0]"
    cfg = load_config(write(tmp_path, full()))
    assert [c.name for c in cfg.global_.notify] == ["ops-ntfy", "ops-hook", "ops-mail"]


@pytest.mark.parametrize(
    "patch,jp",
    [
        ({"reboot": "sometimes"}, "$.hosts[0].reboot"),
        ({"sudo": "yes"}, "$.hosts[0].sudo"),
        ({"id": ""}, "$.hosts[0].id"),
        (
            {
                "hypervisor": {
                    "kind": "proxmox",
                    "cluster": "c",
                    "vmid": 1,
                    "node": "n",
                    "guest_type": "vm",
                    "pre_risky": "none",
                }
            },
            "$.hosts[0].hypervisor.guest_type",
        ),
        (
            {
                "hypervisor": {
                    "kind": "proxmox",
                    "cluster": "c",
                    "vmid": 1,
                    "node": "n",
                    "guest_type": "qemu",
                    "pre_risky": "x",
                }
            },
            "$.hosts[0].hypervisor.pre_risky",
        ),
        (
            {"trees": [{"path": "/a", "kind": "gem", "owner": "o", "manifest": "m"}]},
            "$.hosts[0].trees[0].kind",
        ),
        (
            {"web": [{"server": "caddy", "configtest": "c", "reload": "r"}]},
            "$.hosts[0].web[0].server",
        ),
        (
            {
                "units": [
                    {
                        "name": "a.service",
                        "pickup": "reload",
                        "health": [{"url": "http://a.example.lan/", "expect": "200"}],
                    }
                ]
            },
            "$.hosts[0].units[0].health[0].expect",
        ),
        ({"apt": {"exclude": "linux"}}, "$.hosts[0].apt.exclude"),
    ],
)
def test_field_checks(tmp_path, patch, jp):
    assert err(tmp_path, host_with(**patch)).json_path == jp


def test_deeply_nested_json_refuses(tmp_path):
    e = err(tmp_path, "[" * 100000)
    assert e.json_path == "$"


def test_duplicate_object_key_refuses(tmp_path):
    e = err(tmp_path, '{"schema": 1, "schema": 1}')
    assert e.json_path == "$" and "duplicate key 'schema'" in e.problem
    text = json.dumps(base()).replace('"sudo"', '"sudo"')  # no-op guard
    text = text.replace('"os": "debian12"', '"os": "debian12", "approved": true, "approved": false')
    e = err(tmp_path, text)
    assert "duplicate key 'approved'" in e.problem


def test_vhost_tree_must_name_a_host_tree(tmp_path):
    t = {"path": "/srv/a", "kind": "pip", "owner": "o", "manifest": "r.txt"}
    v = {"name": "x.example.lan", "health": "https://x.example.lan/", "tree": "/srv/a"}
    w = {"server": "nginx", "configtest": "c", "reload": "r", "vhosts": [v]}
    assert (
        load_config(write(tmp_path, host_with(trees=[t], web=[w]))).hosts[0].web[0].vhosts[0].tree
    )
    v["tree"] = "/srv/ghost"
    e = err(tmp_path, host_with(trees=[t], web=[w]))
    assert e.json_path == "$.hosts[0].web[0].vhosts[0].tree"


@pytest.mark.parametrize("key", ["min_release_age_h", "snapshot_retention_h"])
def test_global_hours_must_be_positive(tmp_path, key):
    d = base()
    d["global"] = {key: 0}
    assert err(tmp_path, d).json_path == f"$.global.{key}"
    d["global"] = {key: 1}
    assert load_config(write(tmp_path, d))


@pytest.mark.parametrize("bad", ["garbage", "2026-11-23T00:00:00", "2026-11-23", ""])
def test_timestamps_need_offset(tmp_path, bad):
    d = base()
    d["approved_at"] = bad
    assert err(tmp_path, d).json_path == "$.approved_at"
    d = host_with(paused_until=bad)
    assert err(tmp_path, d).json_path == "$.hosts[0].paused_until"


def test_timestamps_with_offset_ok(tmp_path):
    d = host_with(paused_until="2026-12-01T00:00:00+00:00")
    d["approved_at"] = "2026-11-23T00:00:00-08:00"
    assert load_config(write(tmp_path, d)).hosts[0].paused_until


def test_manifest_starting_with_dash_refuses(tmp_path):
    d = base()
    d["hosts"][0]["trees"] = [
        {"path": "/srv/a", "kind": "pip", "owner": "o", "manifest": "-rreq.txt"}
    ]
    e = err(tmp_path, d)
    assert "$.hosts[0].trees[0].manifest" in str(e)


@pytest.mark.parametrize("bad", ["a].b", "web 1", "-x", ".x", "", "../x", "a" * 65])
def test_host_id_charset_refuses(tmp_path, bad):
    d = base()
    d["hosts"][0]["id"] = bad
    assert "$.hosts[0].id" in str(err(tmp_path, d))


@pytest.mark.parametrize("good", ["h_7f3a", "web-1.example", "a" * 64])
def test_host_id_matching_the_lock_pattern_loads(tmp_path, good):
    d = base()
    d["hosts"][0]["id"] = good
    assert load_config(write(tmp_path, d)).hosts[0].id == good


def test_npm_tree_manifest_must_be_package_json(tmp_path):
    t = {"path": "/srv/a", "kind": "npm", "owner": "o", "manifest": "requirements.txt"}
    e = err(tmp_path, host_with(trees=[t]))
    assert e.json_path == "$.hosts[0].trees[0].manifest"
    assert "package.json" in str(e)
    t["manifest"] = "package.json"
    load_config(write(tmp_path, host_with(trees=[t])))


def test_unknown_key_shown_path_is_the_parent(tmp_path):
    """decision 0068 r7: the validator carries the parent path; the CLI message keeps the key."""
    d = full()
    _inject(d, "hosts.0")
    e = err(tmp_path, d)
    assert e.json_path == "$.hosts[0].typo_key" and e.shown_path == "$.hosts[0]"
    d = full()
    _inject(d, "")
    assert err(tmp_path, d).shown_path == "$"
