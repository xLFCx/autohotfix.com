# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Shape checks for every config field that will reach ssh or a remote shell."""

import copy
import json
from pathlib import Path

import pytest

from autohotfix.config.load import ConfigError, load_config

FIX = Path(__file__).parent / "fixtures"


def full() -> dict:
    return json.loads((FIX / "valid_full.json").read_text())


def load(tmp_path: Path, data: dict):
    p = tmp_path / "config.json"
    p.write_text(json.dumps(data))
    p.chmod(0o600)
    return load_config(p)


def err(tmp_path: Path, data: dict) -> ConfigError:
    with pytest.raises(ConfigError) as ei:
        load(tmp_path, data)
    return ei.value


def h0(d: dict) -> dict:
    return d["hosts"][0]


# -- addr ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "addr",
    [
        "-oProxyCommand=touch /tmp/x",
        "-host.example.lan",
        "host.example.lan.",
        "bad_host.example.lan",
        "a..b",
        "x" * 64 + ".example.lan",
        ".".join(["a" * 63] * 4) + ".lan",  # > 253
        "host-.example.lan",
        "host name",
        "999.1.1.1",  # all-numeric last label: not an IP, not a hostname
        "fe80" + "::1%eth0",
        "user@host.example.lan",
        "host.example.lan:22",
    ],
)
def test_bad_addr_refused(tmp_path, addr):
    d = full()
    h0(d)["addr"] = addr
    e = err(tmp_path, d)
    assert e.json_path == "$.hosts[0].addr", e


@pytest.mark.parametrize(
    "addr", ["192.0.2.10", "2001:db8::10", "web1", "web1.example.lan", "a-b.c-d.example.lan"]
)
def test_good_addr_accepted(tmp_path, addr):
    d = full()
    h0(d)["addr"] = addr
    assert load(tmp_path, d).hosts[0].addr == addr


def test_addr_uniqueness_case_insensitive(tmp_path):
    d = full()
    h0(d)["addr"] = "Web1.Example.LAN"
    d["hosts"][1]["addr"] = "web1.example.lan"
    e = err(tmp_path, d)
    assert e.json_path == "$.hosts[1].addr" and "duplicate" in e.problem


def test_addr_uniqueness_ipv6_canonical(tmp_path):
    d = full()
    h0(d)["addr"] = "2001:db8::10"
    d["hosts"][1]["addr"] = "2001:0DB8:0:0::0010"
    e = err(tmp_path, d)
    assert e.json_path == "$.hosts[1].addr" and "duplicate" in e.problem


def test_host_id_uniqueness_case_insensitive(tmp_path):
    d = full()
    d["hosts"][1]["id"] = "WEB1"
    e = err(tmp_path, d)
    assert e.json_path == "$.hosts[1].id" and "duplicate" in e.problem


# -- usernames ------------------------------------------------------------------


@pytest.mark.parametrize("user", ["-F/dev/null", "root; id", "Root", "1user", "a" * 33, "a b"])
def test_bad_ssh_user_refused(tmp_path, user):
    d = full()
    h0(d)["ssh_user"] = user
    assert err(tmp_path, d).json_path == "$.hosts[0].ssh_user"


@pytest.mark.parametrize("user", ["root; id", "-x", "svc app", "SVC"])
def test_bad_tree_owner_refused(tmp_path, user):
    d = full()
    h0(d)["trees"][0]["owner"] = user
    assert err(tmp_path, d).json_path == "$.hosts[0].trees[0].owner"


@pytest.mark.parametrize("user", ["_svc", "app-svc", "a", "a" * 32, "svc_app9"])
def test_good_usernames(tmp_path, user):
    d = full()
    h0(d)["ssh_user"] = user
    h0(d)["trees"][0]["owner"] = user
    c = load(tmp_path, d)
    assert c.hosts[0].ssh_user == user and c.hosts[0].trees[0].owner == user


# -- unit names -----------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "site.service; rm -rf /",
        "-site.service",
        "site",
        "site.serv",
        "site service.service",
        "a" * 250 + ".service",
        "site.service\n",
    ],
)
def test_bad_unit_name_refused(tmp_path, name):
    d = full()
    h0(d)["units"][2]["name"] = name
    h0(d)["trees"][1]["units"] = []
    assert err(tmp_path, d).json_path == "$.hosts[0].units[2].name"


def test_bad_tree_unit_entry_refused(tmp_path):
    d = full()
    h0(d)["trees"][1]["units"] = ["site.service; id"]
    assert err(tmp_path, d).json_path == "$.hosts[0].trees[1].units[0]"


@pytest.mark.parametrize(
    "name",
    ["getty@tty1.service", "a:b_c.d-e.socket", "x.timer", "x.target", "x.path", "srv-a.mount"],
)
def test_good_unit_names(tmp_path, name):
    d = full()
    h0(d)["units"][2]["name"] = name
    h0(d)["trees"][1]["units"] = [name]
    assert load(tmp_path, d).hosts[0].units[2].name == name


# -- tree path / manifest -------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    ["relative/../../etc", "srv/app", "/srv/../etc", "/srv/./app", "/srv/app/", "//srv", "/a\nb"],
)
def test_bad_tree_path_refused(tmp_path, path):
    d = full()
    h0(d)["trees"][1]["path"] = path
    assert err(tmp_path, d).json_path == "$.hosts[0].trees[1].path"


@pytest.mark.parametrize("m", ["../requirements.txt", "/etc/passwd", "a/b", ".", "..", "x\n"])
def test_bad_manifest_refused(tmp_path, m):
    d = full()
    h0(d)["trees"][0]["manifest"] = m
    assert err(tmp_path, d).json_path == "$.hosts[0].trees[0].manifest"


@pytest.mark.parametrize("field", ["ssh_user", "addr"])
def test_trailing_newline_refused(tmp_path, field):
    d = full()
    h0(d)[field] = h0(d)[field] + "\n"
    assert err(tmp_path, d).json_path == f"$.hosts[0].{field}"


def test_window_time_trailing_newline_refused(tmp_path):
    d = full()
    h0(d)["windows"]["deploy"][0][0] = "02:00\n"
    assert err(tmp_path, d).json_path == "$.hosts[0].windows.deploy[0][0]"


def test_good_tree_paths(tmp_path):
    d = full()
    h0(d)["trees"][1]["path"] = "/"
    assert load(tmp_path, d).hosts[0].trees[1].path == "/"


# -- URLs -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "file:///" + "etc/shadow",
        "ftp://app.example.lan/",
        "http://",
        "https:///path",
        "app.example.lan/healthz",
        "https://app.example.lan/a b",
        "https://app.example.lan/\n",
    ],
)
def test_bad_health_urls_refused(tmp_path, url):
    d = full()
    h0(d)["units"][0]["health"][0]["url"] = url
    assert err(tmp_path, d).json_path == "$.hosts[0].units[0].health[0].url"
    d = full()
    h0(d)["web"][0]["vhosts"][0]["health"] = url
    assert err(tmp_path, d).json_path == "$.hosts[0].web[0].vhosts[0].health"


@pytest.mark.parametrize(
    "url", ["http://192.0.2.10:8080/healthz", "https://app.example.lan/", "http://[2001:db8::1]/"]
)
def test_good_health_urls(tmp_path, url):
    d = full()
    h0(d)["units"][0]["health"][0]["url"] = url
    h0(d)["web"][0]["vhosts"][0]["health"] = url
    assert load(tmp_path, d).hosts[0].units[0].health[0].url == url


# -- conservative names -----------------------------------------------------------


@pytest.mark.parametrize("field", ["node", "cluster", "backup_storage"])
@pytest.mark.parametrize("val", ["-x", "a b", "a;b", ".x", "a/b"])
def test_bad_hypervisor_names_refused(tmp_path, field, val):
    d = full()
    h0(d)["hypervisor"][field] = val
    assert err(tmp_path, d).json_path == f"$.hosts[0].hypervisor.{field}"


@pytest.mark.parametrize("val", ["-x", "a b", "a;b", "*.example.lan"])
def test_bad_vhost_name_refused(tmp_path, val):
    d = full()
    h0(d)["web"][0]["vhosts"][0]["name"] = val
    assert err(tmp_path, d).json_path == "$.hosts[0].web[0].vhosts[0].name"


def test_good_conservative_names(tmp_path):
    d = full()
    h0(d)["hypervisor"]["node"] = "Node_1.example.lan"
    h0(d)["web"][0]["vhosts"][0]["name"] = "app-1.example.lan"
    load(tmp_path, d)


# -- commands -------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["apachectl graceful\nrm -rf /", "x\x00y", "a\rb"])
def test_commands_refuse_nul_and_newline(tmp_path, bad):
    cases = [
        (lambda d: h0(d)["units"][0].__setitem__("pickup", "graceful:" + bad), "units[0].pickup"),
        (lambda d: h0(d)["units"][0].__setitem__("precheck", bad), "units[0].precheck"),
        (lambda d: h0(d)["web"][0].__setitem__("configtest", bad), "web[0].configtest"),
        (lambda d: h0(d)["web"][0].__setitem__("reload", bad), "web[0].reload"),
    ]
    for patch, jp in cases:
        d = full()
        patch(d)
        assert err(tmp_path, d).json_path == f"$.hosts[0].{jp}"


def test_commands_stay_free_text(tmp_path):
    d = full()
    h0(d)["units"][0]["precheck"] = "cd /srv/app && venv/bin/python -c 'import app; print(1)' | cat"
    load(tmp_path, d)


# -- web.server unique ------------------------------------------------------------


def test_web_server_unique_within_host(tmp_path):
    d = full()
    h0(d)["web"].append(copy.deepcopy(h0(d)["web"][0]))
    h0(d)["web"][1]["vhosts"] = []
    e = err(tmp_path, d)
    assert e.json_path == "$.hosts[0].web[1].server" and "duplicate" in e.problem
