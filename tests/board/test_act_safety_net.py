# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/safety_net` (decision 0075 r4; 0069 as amended 2026-12-01): a pick from the
inventory's stored choice becomes a `hosts[<id>].hypervisor` person proposal."""

from __future__ import annotations

import pytest

from autohotfix import approve as approve_mod
from autohotfix.board import _act
from autohotfix.config.write import load_live
from autohotfix.inventory import _hv_match
from autohotfix.state import inventory as docs
from tests.board._pages_env import APP, app_client, make
from tests.board.test_act import BY, WHY, _count, _loc, _msg, _msg_raw, _open, _post
from tests.engine.test_run import LAB_CONN, _doc, _host
from tests.inventory.test_run import MAC, TARGETS, HostFake, NetHv, _guest

GUEST = {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1", "guest_type": "qemu"}
TGT = [
    {"storage": "nfs-bk", "free": 5 * 10**11, "need": 2 * 10**9, "usable": True, "why": ""},
    {"storage": "pbs-off", "free": 0, "need": 2 * 10**9, "usable": False,
     "why": "backup storage pbs-off is not active or does not hold backups"},
    {"storage": "nfs-192.0.2.10", "free": 10**12, "need": 2 * 10**9, "usable": True, "why": ""},
]  # fmt: skip
CHOICE = {"guest": GUEST, "name": "guest101", "why": "disk scsi0 cannot be snapshotted",
          "targets": TGT}  # fmt: skip
BLOCK = {**GUEST, "pre_risky": "backup", "backup_storage": "local"}


def _env(tmp_path, choice=CHOICE, web2_block=True):
    web2 = _host("web2", "192.0.2.11", [APP])
    if web2_block:
        web2["hypervisor"] = {**BLOCK, "vmid": 102}
    doc = _doc([_host("web1", "192.0.2.10", [APP]), web2])
    doc["hypervisors"] = [LAB_CONN]
    env = make(tmp_path, doc)
    if choice is not None:
        _inv(env, "web1", {"sections": {"hypervisor": {"ok": True, "data": {}, "choice": choice}}})
    return env, app_client(env, tmp_path)


def _inv(env, host, doc) -> None:
    s = env.store()
    try:
        docs.add(s, host, doc)
    finally:
        s.close()


def _sn(c, host="web1", choice="nfs-bk", **extra):
    return _post(c, "safety_net", host=host, choice=choice, back="/setup", **extra)


def _nothing_written(env, before) -> None:
    assert _open(env) == [] and _count(env) == before


def test_backup_choice_writes_proposal(tmp_path):
    """0075 r4: a usable stored target gives the stored guest fields plus pre_risky backup and
    the storage, as one person proposal via board; no ledger row; the message is exact."""
    env, c = _env(tmp_path)
    rows = _count(env)
    r = _sn(c)
    assert _loc(r) == "/setup"
    (p,) = _open(env)
    assert _msg(c, r) == (
        f"safety net for web1: proposal #{p.id} (backup to nfs-bk); approve it on Proposals"
    )
    assert (p.source, p.host_id, p.path) == ("person", "web1", "hosts[web1].hypervisor")
    assert p.value == {**GUEST, "pre_risky": "backup", "backup_storage": "nfs-bk"}
    assert p.evidence == {"base_version": 1, "reason": WHY, "by": BY, "via": "board"}
    assert _count(env) == rows  # the proposal is the record (0075 r4)


def test_none_choice_has_no_storage_key(tmp_path):
    """0075 r4: "none" gives pre_risky "none" and no backup_storage key."""
    env, c = _env(tmp_path)
    r = _sn(c, choice="none")
    (p,) = _open(env)
    assert p.value == {**GUEST, "pre_risky": "none"} and "backup_storage" not in p.value
    assert _msg(c, r) == (f"safety net for web1: proposal #{p.id} (none); approve it on Proposals")


def test_refused_when_block_exists(tmp_path):
    """0075 r4: a host that already has a hypervisor block is refused, nothing written."""
    env, c = _env(tmp_path)
    _inv(env, "web2", {"sections": {"hypervisor": {"ok": True, "choice": CHOICE}}})
    before = _count(env)
    msg = _msg(c, _sn(c, host="web2"))
    assert msg == "refused: host web2 already has a safety net"
    _nothing_written(env, before)


def test_second_submit_refused_open_proposal(tmp_path):
    """0075 r4: an open hosts[<id>].hypervisor proposal refuses a second pick."""
    env, c = _env(tmp_path)
    _sn(c)
    (p,) = _open(env)
    msg = _msg(c, _sn(c, choice="none"))
    assert msg == "refused: a safety-net proposal for web1 is already open"
    assert [q.id for q in _open(env)] == [p.id]


@pytest.mark.parametrize(
    "doc",
    [
        None,
        {"sections": {"hypervisor": {"ok": True, "data": {}}}},
        {"sections": {"hypervisor": {"ok": True, "choice": None}}},
        {"sections": {"hypervisor": {"ok": True, "choice": "x"}}},
        {"sections": {"hypervisor": "x"}},
        {"sections": {}},
        {"sections": []},
        {},
        [],
        {"sections": {"hypervisor": {"choice": {**CHOICE, "guest": "x"}}}},
        {"sections": {"hypervisor": {"choice": {**CHOICE, "guest": {**GUEST, "pre_risky": "x"}}}}},
        {"sections": {"hypervisor": {"choice": {**CHOICE, "guest": {**GUEST, "kind": "vmware"}}}}},
        {"sections": {"hypervisor": {"choice": {**CHOICE, "targets": "x"}}}},
        {"sections": {"hypervisor": {"choice": {**CHOICE, "targets": ["x"]}}}},
        {"sections": {"hypervisor": {"choice": {**CHOICE, "targets": [{"storage": 1}]}}}},
        {"sections": {"hypervisor": {"choice": {k: v for k, v in CHOICE.items()
                                                if k != "targets"}}}},
    ],
)  # fmt: skip
def test_refused_without_stored_choice(tmp_path, doc):
    """0075 r4: no inventory document, or one without a well-formed choice (an old or
    hand-edited document), is "run inventory", nothing written."""
    env, c = _env(tmp_path, choice=None)
    if doc is not None:
        _inv(env, "web1", doc)
    before = _count(env)
    for pick in ("nfs-bk", "none"):
        assert (
            _msg(c, _sn(c, choice=pick)) == "refused: no safety-net choice for web1: run inventory"
        )
    _nothing_written(env, before)


def test_newest_document_decides(tmp_path):
    """0075 r4: the choice is read from the latest inventory document only."""
    env, c = _env(tmp_path)
    _inv(env, "web1", {"sections": {"hypervisor": {"ok": True, "data": {}}}})
    assert _msg(c, _sn(c)) == "refused: no safety-net choice for web1: run inventory"
    assert _open(env) == []


def test_choice_uses_stored_targets_only(tmp_path):
    """0075 r4: an unknown storage and an unusable stored one are refused; a stored usable one
    is accepted."""
    env, c = _env(tmp_path)
    before = _count(env)
    for s in ("local", "pbs-off", "NFS-BK"):
        msg = _msg(c, _sn(c, choice=s))
        assert msg == f"refused: storage {s} is not a usable backup storage for web1"
    _nothing_written(env, before)
    _sn(c, choice="nfs-bk")
    (p,) = _open(env)
    assert p.value["backup_storage"] == "nfs-bk"


def test_usable_must_be_true_not_truthy(tmp_path):
    """0075 r4: a hand-edited `usable` that is not the boolean true is not usable."""
    tgt = [{**TGT[0], "usable": 1}]
    env, c = _env(tmp_path, choice={**CHOICE, "targets": tgt})
    assert _msg(c, _sn(c)) == "refused: storage nfs-bk is not a usable backup storage for web1"
    assert _open(env) == []


def test_invalid_stored_guest_refused_by_validator(tmp_path):
    """0075 r4: the value passes `_hv.guest` before `person_propose`; a failure is a refusal
    with the validator's text, nothing written."""
    env, c = _env(tmp_path, choice={**CHOICE, "guest": {**GUEST, "vmid": 0}})
    before = _count(env)
    msg = _msg(c, _sn(c))
    assert msg.startswith("refused: $.hypervisor") and "vmid" in msg
    _nothing_written(env, before)


@pytest.mark.parametrize(
    ("fields", "named"),
    [
        ({"host": "web 1"}, "host"),
        ({"host": ""}, "host"),
        ({"host": None}, "host"),
        ({"choice": "../x"}, "choice"),
        ({"choice": ""}, "choice"),
        ({"choice": "-bk"}, "choice"),
        ({"choice": "a b"}, "choice"),
        ({"choice": None}, "choice"),
        ({"host": "web9"}, "host"),
        ({"by": ""}, "by"),
        ({"reason": ""}, "reason"),
    ],
)
def test_bad_fields_400(tmp_path, fields, named):
    """0075 r4, 0069 r3/r4: a bad field shape, a host not in the config or bad by/reason is a
    400 naming the field; nothing is written."""
    env, c = _env(tmp_path)
    before = _count(env)
    form = {"host": "web1", "choice": "nfs-bk"} | fields
    r = _post(c, "safety_net", back="/setup", **{k: v for k, v in form.items() if v is not None})
    assert r["status"] == 400
    assert f"bad request: {named}" in r["body"]
    _nothing_written(env, before)


def test_message_has_no_known_address(tmp_path):
    """0075 r4, 0068 r7: a storage name that embeds a configured host's IPv4 never reaches the
    message as an address."""
    env, c = _env(tmp_path)
    r = _sn(c, choice="nfs-192.0.2.10")
    stored = _msg_raw(c, r)
    (p,) = _open(env)
    assert p.value["backup_storage"] == "nfs-192.0.2.10"
    assert "192.0.2.10" not in stored and stored.startswith(
        f"safety net for web1: proposal #{p.id} (backup to nfs-"
    )
    assert "<address of web1>" in stored


def test_refusal_has_no_known_address(tmp_path):
    """0075 r4, 0068 r7: a refusal quoting the storage name is redacted the same way."""
    _, c = _env(tmp_path)
    stored = _msg_raw(c, _sn(c, choice="bk-192.0.2.11"))
    assert stored.startswith("refused: storage bk-") and "192.0.2.11" not in stored


def test_approved_proposal_loads_and_next_inventory_keeps_it(tmp_path):
    """0075 r4: the approved value loads through the validated loader, and the next inventory
    keeps it (fill-only): the same value, no choice, so nothing new is proposed."""
    env, c = _env(tmp_path)
    _sn(c)
    (p,) = _open(env)
    s = env.store()
    try:
        assert approve_mod.approve(s, env.cfg, [p.id], "op", 1) == 2
    finally:
        s.close()
    cfg = load_live(env.cfg)[1]
    (host,) = [h for h in cfg.hosts if h.id == "web1"]
    assert host.hypervisor is not None
    assert (host.hypervisor.pre_risky, host.hypervisor.backup_storage) == ("backup", "nfs-bk")
    hv = NetHv(guests=[_guest(101, MAC)], targets=TARGETS)
    out = _hv_match.propose(host, HostFake(), {"lab": hv}, {})
    assert out.value == p.value and "choice" not in out.section
    assert not any("no snapshot is possible" in n for n in out.notes)


def test_back_setup_allowed(tmp_path):
    """0069 r4 as amended 2026-12-01: `back` may also be /setup."""
    _, c = _env(tmp_path)
    for back, want in [("/setup", "/setup"), ("/setup/", "/"), ("/setup/x", "/"),
                       ("/setupx", "/"), ("/hosts", "/hosts")]:  # fmt: skip
        assert _loc(_post(c, "kill_clear", back=back)) == want, back


def test_action_table_entries():
    assert _act.ACTIONS["safety_net"] == ("host", "choice")
    ok = _act._FIELD_OK["choice"]
    assert ok("none") and ok("nfs-bk") and ok("local.zfs_1")
    assert not any(ok(x) for x in ("", "-a", ".a", "a/b", "a b", "a\n"))
    assert _act._BACK.match("/setup")


def test_none_pick_refused_when_a_storage_is_named_none(tmp_path):
    """0075 r4/r6: with a stored target named `none`, the pick "none" is ambiguous (it could
    be that storage's radio): refused, nothing written. Other picks still work."""
    tgt = [
        *TGT,
        {
            "storage": "none",
            "free": 10**12,
            "need": 1,
            "usable": False,
            "why": "a storage named none cannot be chosen here: use proposals add",
        },
    ]
    env, c = _env(tmp_path, choice={**CHOICE, "targets": tgt})
    before = _count(env)
    assert _msg(c, _sn(c, choice="none")) == (
        "refused: storage none is ambiguous here: use proposals add"
    )
    _nothing_written(env, before)
    _sn(c, choice="nfs-bk")
    (p,) = _open(env)
    assert p.value["backup_storage"] == "nfs-bk"
