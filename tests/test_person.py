# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`_person.check`: the paths a person may add, no secrets, and the full loader (decision 0060)."""

from __future__ import annotations

import pytest

from autohotfix import _person

HOST = {"id": "web1", "addr": "192.0.2.10", "ssh_user": "root", "os": "debian-12",
        "windows": {"tz": "UTC"}}  # fmt: skip
CONN = {"id": "lab", "kind": "proxmox", "url": "https://pve1.example:8006",
        "token_id": "autohotfix@pve!nets", "tls_fingerprint": "ab" * 32}  # fmt: skip
GUEST = {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1",
         "guest_type": "qemu", "pre_risky": "snapshot"}  # fmt: skip


def cfg(**top):
    return {"schema": 1, "version": 2, "approved_by": "op", "approved_at": "2026-11-27T10:00:00Z",
            "hosts": [dict(HOST)], **top}  # fmt: skip


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("hosts[web1].approved", True),
        ("hosts[web1].low_risk_during_watch", False),
        ("hosts[web1].windows", {"tz": "UTC", "deploy": [["01:00", "05:00"]]}),
        ("hosts[web1].reboot", "allowed"),
        ("hosts[web1].apt.enabled", False),
        ("hosts[web1].apt.exclude", ["nginx*"]),
        ("hosts[web1].apt.origins_off", ["examplevendor"]),
        ("hosts[web1].reboot_group", "g1"),
        ("hypervisors[lab]", CONN),
    ],
)
def test_allowed_paths_pass(path, value):
    """decision 0060 r2: every listed path is accepted when the result loads."""
    assert _person.check(cfg(), path, value) == ""


def test_host_hypervisor_needs_its_connection():
    """decision 0060 r1: the full loader runs, so a guest naming no connection is refused."""
    assert "no hypervisors[] entry" in _person.check(cfg(), "hosts[web1].hypervisor", GUEST)
    assert _person.check(cfg(hypervisors=[CONN]), "hosts[web1].hypervisor", GUEST) == ""


@pytest.mark.parametrize(
    "path",
    ["hosts[web1].trees", "hosts[web1].addr", "hosts[web1]", "hypervisors", "global",
     "hypervisors[lab].url", "hosts[web1].approved.x", "version", "hosts[bad id].approved"],
)  # fmt: skip
def test_paths_outside_the_list_are_refused(path):
    """decision 0060 r2: any other path is refused, the bare `hypervisors` included."""
    got = _person.check(cfg(), path, True)
    assert got and "not a path a person adds" in got


def test_allowed_patterns_use_the_config_id_shape():
    assert any(p.fullmatch("hosts[h_1a2b3c4d].approved") for p in _person.ALLOWED)
    assert not any(p.fullmatch("hosts[-x].approved") for p in _person.ALLOWED)
    assert not any(p.fullmatch("hosts[web1].approved\n") for p in _person.ALLOWED)


@pytest.mark.parametrize("key", ["token", "secret", "password", "private_key", "Token"])
def test_secret_keys_refused_at_any_depth_without_the_value(key):
    """decision 0060 r3 / decision 0044: a secret-named key is refused; the value is never echoed."""
    value = CONN | {"a": [{"b": {key: "s3cr3t-value"}}]}
    got = _person.check(cfg(), "hypervisors[lab]", value)
    assert key in got and "s3cr3t-value" not in got and "--secrets-dir" in got


def test_token_id_is_not_a_secret_key():
    assert _person.SECRET_KEYS == frozenset({"token", "secret", "password", "private_key"})
    assert _person.check(cfg(), "hypervisors[lab]", CONN) == ""


def test_value_that_would_not_load_names_the_loader_failure():
    """decision 0060 r1: the loader's failure text, at the JSON path it names."""
    got = _person.check(cfg(), "hosts[web1].approved", "yes")
    assert got.startswith("the config would not load: $.hosts[0].approved:")


def test_unknown_host_is_refused():
    got = _person.check(cfg(), "hosts[web9].approved", True)
    assert "web9" in got


def test_check_does_not_mutate_the_document():
    d = cfg()
    _person.check(d, "hypervisors[lab]", CONN)
    assert d == cfg()


def test_refusal_names_rule_for_path_and_secret():
    """decision 0060 r6: `refusal` is the approve-time re-check: path (r2), then secret (r3)."""
    assert _person.refusal("hosts[web1].apt.exclude", ["x"]) == ""
    assert "not a path a person adds" in _person.refusal("hosts[web1].trees", [])
    why = _person.refusal("hypervisors[lab]", {"a": {"token": "s3cr3t"}})
    assert "token" in why and "s3cr3t" not in why


NTFY = {"name": "ops", "kind": "ntfy", "url": "https://ntfy.example", "topic": "ahf", "auth": True}


def test_global_notify_is_a_person_path_even_without_a_global_block():
    """decision 0060 r2 as amended 2026-12-05 (launch review B8): `global.notify` (the whole
    channel list) is a path a person adds; a config with no `global` block gets one."""
    assert _person.allowed("global.notify")
    assert _person.check(cfg(), "global.notify", [NTFY]) == ""
    assert _person.check(cfg(**{"global": {"min_release_age_h": 24}}), "global.notify", []) == ""
    assert _person.host_id("global.notify") is None


@pytest.mark.parametrize("path", ["global", "global.cve", "global.notify[ops]", "global.breaker"])
def test_other_global_paths_stay_refused(path):
    got = _person.check(cfg(), path, [])
    assert got and "not a path a person adds" in got


def test_global_notify_refuses_a_secret_and_a_bad_channel():
    """decision 0060 r3: a channel never carries its secret; r1: the loader checks the list."""
    got = _person.check(cfg(), "global.notify", [NTFY | {"password": "dummy-not-a-secret"}])
    assert "password" in got and "dummy-not-a-secret" not in got
    got = _person.check(cfg(), "global.notify", [NTFY | {"url": "http://ntfy.example"}])
    assert got.startswith("the config would not load: $.global.notify[0].auth")
