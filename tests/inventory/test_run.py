# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One host's inventory end to end: probes, document, proposals, ledger (decisions 0054, 0055)."""

from __future__ import annotations

import copy
import json

import pytest

from autohotfix.approve import bootstrap
from autohotfix.config.write import load_live
from autohotfix.hypervisor.base import Capacity, GuestFacts, HvFailed
from autohotfix.hypervisor.listing import GuestList, GuestListing
from autohotfix.inventory import info, trees
from autohotfix.inventory.run import inventory_host
from autohotfix.state import inventory as docs
from autohotfix.state.store import Store
from autohotfix.target.runner import Result, TargetUnreachable
from tests.importer.test_facts import ETH0
from tests.inventory.test_info import CRON_SECRET, CRONTAB

MAC = "02:00:00:00:00:01"
OSR = 'ID=debian\nVERSION_ID="12"\n'
LIST = ["systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend"]
HEAD = ["systemctl", "show", "--no-pager", "-p",
        "ExecStart,WorkingDirectory,User,MainPID,ActiveState,FragmentPath", "--"]  # fmt: skip
UNITS = ("app-web.service", "nginx.service", "site.service")
NGINX = """# configuration file /etc/nginx/nginx.conf:
http {
    include /etc/nginx/sites-enabled/*;
}

# configuration file /etc/nginx/sites-enabled/shop:
server {
    listen 443 ssl;
    server_name shop.example;
    ssl_certificate_key /srv/tls/NGINX_SENTINEL.key;
    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}
"""


def _ok(out: str | bytes) -> Result:
    return Result(0, out.encode() if isinstance(out, str) else out, b"", False, False)


def _show(exe: str, wd: str, pid: int) -> str:
    return (f"ExecStart={{ path={exe} ; argv[]={exe} --secret-arg SHOW_SENTINEL ; "
            f"ignore_errors=no }}\nWorkingDirectory={wd}\nUser=svc\nMainPID={pid}\n"
            "ActiveState=active\nFragmentPath=/etc/systemd/system/x.service\n")  # fmt: skip


def _present(binary: str, there: bool) -> tuple:
    return (("sh", "-c", 'command -v "$1"', "sh", binary), Result(0 if there else 1, b"", b""))


FILES = b"\0".join([b"/srv/app/venv/pyvenv.cfg", b"/srv/app/requirements.txt",
                    b"/srv/site/package.json", b"/srv/site/package-lock.json"]) + b"\0"  # fmt: skip
SS = ("LISTEN 0 4096 127.0.0.1:8000 0.0.0.0:* users:((\"python\",pid=100,fd=3))\n"
      "LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=300,fd=6))\n"
      "LISTEN 0 511 127.0.0.1:3000 0.0.0.0:* users:((\"node\",pid=200,fd=9))\n")  # fmt: skip


def host_answers() -> dict[tuple, object]:
    """Every fixed command a healthy fixture host answers; anything else is a test failure."""
    show = "\n".join([_show("/srv/app/venv/bin/gunicorn", "/srv/app", 100),
                      _show("/usr/sbin/nginx", "/", 300),
                      _show("/usr/bin/node", "/srv/site", 200)])  # fmt: skip
    return {
        ("cat", "/etc/os-release"): _ok(OSR),
        ("uname", "-r"): _ok("6.1.0-27-amd64\n"),
        ("test", "-e", "/var/run/reboot-required"): Result(0, b"", b""),
        tuple(LIST): _ok("".join(f"{u} loaded active running x\n" for u in UNITS)),
        (*HEAD, *UNITS): _ok(show),
        ("ss", "-Htlnp"): _ok(SS),
        tuple(trees.FIND): _ok(FILES),
        ("stat", "-c", "%U", "--", "/srv/app/requirements.txt", "/srv/site/package.json"):
            _ok("app-owner\nsite-owner\n"),
        _present("apachectl", False)[0]: _present("apachectl", False)[1],
        _present("nginx", True)[0]: _present("nginx", True)[1],
        ("nginx", "-T"): _ok(NGINX),
        tuple(info.TIMERS): _ok("n/a n/a n/a n/a apt-daily.timer apt-daily.service\n"),
        ("crontab", "-l", "-u", "app-owner"): _ok(CRONTAB),
        ("crontab", "-l", "-u", "site-owner"): Result(1, b"", b"no crontab for site-owner\n"),
        tuple(info.CRON_D): _ok(b"php\0"),
        _present("docker", True)[0]: _present("docker", True)[1],
        _present("podman", False)[0]: _present("podman", False)[1],
        tuple(info.APT): _ok("Listing...\ncurl/stable 8.0-2 amd64 [upgradable from: 8.0-1]\n"),
        ("ip", "-o", "link"): _ok(ETH0),
    }  # fmt: skip


class HostFake:
    """Answers by argv; an argv outside the fixed set fails the test (decision 0054 r1)."""

    def __init__(self, answers=None):
        self.answers = answers if answers is not None else host_answers()
        self.calls: list[tuple] = []

    def run(self, argv, *, as_user=None, input=None, timeout=120.0, home=None):
        key = tuple(argv)
        self.calls.append(key)
        if key not in self.answers:
            raise AssertionError(f"command outside the fixed set: {argv!r}")
        got = self.answers[key]
        if isinstance(got, Exception):
            raise got
        return got


class FakeHv:
    kind = "proxmox"
    supports = frozenset({"snapshot", "backup"})

    def __init__(self, guests=None, raises=None, snapshot_ok=True):
        self.guests = guests if guests is not None else [_guest(101, MAC)]
        self.raises, self.snapshot_ok, self.read = raises, snapshot_ok, []

    def list_guests(self):
        if self.raises is not None:
            raise self.raises
        return GuestList(self.guests)

    def guest(self, hv):
        self.read.append(hv)
        why = "" if self.snapshot_ok else "storage local-lvm cannot snapshot"
        cap = Capacity("local-lvm", 10**12, 10**9, self.snapshot_ok, why)
        return GuestFacts(str(hv.vmid), "pve1", True, frozenset({MAC}), (cap,), None)


def _guest(vmid: int, mac: str, ips=()) -> GuestListing:
    ref = {"vmid": vmid, "node": "pve1", "guest_type": "qemu"}
    return GuestListing("proxmox", "lab", ref, f"guest{vmid}", frozenset({mac}),
                        frozenset(ips), True)  # fmt: skip


HOST = {"id": "web1", "addr": "192.0.2.10", "ssh_user": "autohotfix", "os": "debian-12",
        "windows": {"tz": "UTC"}}  # fmt: skip
CONN = {"id": "lab", "kind": "proxmox", "url": "https://pve1.example:8006",
        "token_id": "autohotfix@pve!snap", "tls_fingerprint": "ab" * 32}  # fmt: skip


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.close()


def config(tmp_path, store, host=None):
    d = tmp_path / "cfg"
    bootstrap(d, {"schema": 1, "hypervisors": [CONN], "hosts": [host or HOST]}, "op", store)
    return load_live(d)[1]


def _props(store):
    return {p.path.split(".", 1)[1]: p for p in store.open_proposals("web1")}


def test_info_is_never_proposed(tmp_path, store):
    """Informational facts are stored in the document only (decision 0054 r6)."""
    cfg = config(tmp_path, store)
    res = inventory_host(store, cfg, cfg.hosts[0], HostFake(), {"lab": FakeHv()})
    assert res.outcome == "passed"
    assert set(_props(store)) == {"trees", "units", "web", "hypervisor"}  # os is unchanged
    doc = docs.latest(store, "web1")
    parts = doc["sections"]["info"]["parts"]
    assert parts["apt"]["data"] == {"upgradable": 1}
    assert parts["containers"]["data"] == {"docker": True, "podman": False}
    assert parts["cron"]["data"]["owners"]["site-owner"]["entries"] == 0
    assert doc["sections"]["os"]["data"]["reboot_required"] is True
    assert sorted(doc["proposals"]) == sorted(res.proposal_ids)
    blob = json.dumps([p.value for p in store.open_proposals()])
    for word in ("upgradable", "crontab", "apt-daily", "docker", "6.1.0-27", "reboot"):
        assert word not in blob
    (row,) = [r for r in store.ledger("web1") if r.kind == "inventory_run"]
    assert row.payload == {"host": "web1", "outcome": "passed",
                           "proposals": res.proposal_ids, "notes_count": len(res.notes)}  # fmt: skip


def test_unit_health_and_ports_from_proxied_vhost_end_to_end(tmp_path, store):
    """nginx proxy_pass to 127.0.0.1:8000 gives the unit owning 8000 that vhost's health
    (decision 0054 r4, r5)."""
    cfg = config(tmp_path, store)
    inventory_host(store, cfg, cfg.hosts[0], HostFake(), {})
    units = {u["name"]: u for u in _props(store)["units"].value}
    assert units["app-web.service"] == {"name": "app-web.service", "pickup": "restart",
                                        "health": [{"url": "https://shop.example/"}],
                                        "ports": [8000]}  # fmt: skip
    assert units["site.service"] == {"name": "site.service", "pickup": "restart", "ports": [3000]}
    assert "nginx.service" not in units  # imports no managed tree


def test_operator_health_is_never_overwritten(tmp_path, store):
    """The fill-only merge keeps a configured health URL (decision 0054 r7)."""
    mine = {"name": "app-web.service", "pickup": "graceful:kill -HUP 1",
            "health": [{"url": "https://app.example/healthz", "expect": 204}]}  # fmt: skip
    cfg = config(tmp_path, store, {**HOST, "units": [mine]})
    inventory_host(store, cfg, cfg.hosts[0], HostFake(), {})
    units = {u["name"]: u for u in _props(store)["units"].value}
    assert units["app-web.service"]["health"] == mine["health"]
    assert units["app-web.service"]["pickup"] == "graceful:kill -HUP 1"
    assert units["app-web.service"]["ports"] == [8000]  # absent field filled


def test_hypervisor_match_proposes_proxmox_fields(tmp_path, store):
    """One MAC match gives the kind's fields, pre_risky snapshot, backup_storage null (0055)."""
    cfg = config(tmp_path, store)
    hv = FakeHv(guests=[_guest(101, MAC), _guest(102, "02:00:00:00:00:99")])
    inventory_host(store, cfg, cfg.hosts[0], HostFake(), {"lab": hv})
    p = _props(store)["hypervisor"]
    assert p.value == {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1",
                       "guest_type": "qemu", "pre_risky": "snapshot", "backup_storage": None}  # fmt: skip
    assert p.evidence == {"connection": "lab", "guest": "guest101", "matched by": f"mac {MAC}",
                          "base_version": 1}  # fmt: skip
    assert [h.vmid for h in hv.read] == [101]


def test_snapshot_not_possible_proposes_nothing_and_says_why(tmp_path, store):
    """decision 0055 r2 as amended 2026-11-27 (final review I4): with no snapshot possible,
    approving a guest match must not set pre_risky "none" (no net) behind the person's back:
    nothing is proposed for hypervisor, and the note names the guest, the reason and the
    person's choice. The other proposals are kept."""
    cfg = config(tmp_path, store)
    res = inventory_host(store, cfg, cfg.hosts[0], HostFake(), {"lab": FakeHv(snapshot_ok=False)})
    props = _props(store)
    assert "hypervisor" not in props and "units" in props
    assert (
        res.outcome == "passed"
        and (
            f"hypervisor: guest guest101 matched (mac {MAC}), but no snapshot is possible: "
            "storage local-lvm cannot snapshot; nothing proposed: add the hypervisor block by "
            'hand with a backup storage or pre_risky "none"'
        )
        in res.notes
    )


def test_no_snapshot_keeps_the_operators_own_block_for_the_same_guest(tmp_path, store):
    """The operator already chose the net for this guest by hand: nothing to propose."""
    hv = {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1", "guest_type": "qemu",
          "pre_risky": "backup", "backup_storage": "local"}  # fmt: skip
    cfg = config(tmp_path, store, {**HOST, "hypervisor": hv})
    res = inventory_host(store, cfg, cfg.hosts[0], HostFake(), {"lab": FakeHv(snapshot_ok=False)})
    assert "hypervisor" not in _props(store)
    assert not any("no snapshot is possible" in n for n in res.notes)


def test_several_guests_match_propose_nothing(tmp_path, store):
    cfg = config(tmp_path, store)
    hv = FakeHv(guests=[_guest(101, MAC), _guest(102, MAC)])
    res = inventory_host(store, cfg, cfg.hosts[0], HostFake(), {"lab": hv})
    assert "hypervisor" not in _props(store)
    assert "several guests match: guest101, guest102" in res.notes


def test_listing_error_keeps_other_proposals(tmp_path, store):
    """A listing failure or an unbuildable connection is a note, never a stop (0055 r4)."""
    cfg = config(tmp_path, store)
    hv = FakeHv(raises=HvFailed("proxmox api: rc 401"))
    res = inventory_host(store, cfg, cfg.hosts[0], HostFake(), {"lab": hv},
                         {"esx": "secret: file mode 0644"})  # fmt: skip
    assert res.outcome == "passed"
    assert set(_props(store)) == {"trees", "units", "web"}
    assert "hypervisor lab: listing failed: proxmox api: rc 401" in res.notes
    assert "hypervisor esx: secret: file mode 0644" in res.notes
    assert "hypervisor matching incomplete: nothing proposed" in res.notes


def test_unreachable_host_is_did_not_run_no_proposals(tmp_path, store):
    """Decision 0054 r9 / 0021: nothing more is sent once the host is lost."""
    cfg = config(tmp_path, store)
    fake = HostFake({("cat", "/etc/os-release"): TargetUnreachable("web1", "connect refused")})
    hv = FakeHv()
    res = inventory_host(store, cfg, cfg.hosts[0], fake, {"lab": hv})
    assert res.outcome == "did_not_run" and res.proposal_ids == []
    assert res.notes == ["unreachable: web1: connect refused"]
    assert store.open_proposals() == [] and fake.calls == [("cat", "/etc/os-release")]
    assert hv.read == []
    (row,) = [r for r in store.ledger("web1") if r.kind == "inventory_run"]
    assert row.payload["outcome"] == "did_not_run"


def test_inventory_stores_doc_even_with_failed_sections(tmp_path, store):
    """A failed section is kept with its reason and proposes nothing (decision 0054 r8, r9)."""
    cfg = config(tmp_path, store)
    answers = host_answers()
    answers[("ss", "-Htlnp")] = Result(1, b"", b"x")
    answers[tuple(trees.FIND)] = Result(2, b"", b"find: permission denied")
    res = inventory_host(store, cfg, cfg.hosts[0], HostFake(answers), {})
    assert res.outcome == "passed"
    assert set(_props(store)) == set()  # os unchanged; trees/units/web all depend on failures
    s = docs.latest(store, "web1")["sections"]
    assert s["listeners"] == {"ok": False, "why": "ss: rc 1"}
    assert s["trees"]["ok"] is False and s["trees"]["why"].startswith("find: rc 2")
    assert s["web"] == {"ok": False, "why": "not read: needs the trees and listeners sections"}
    assert s["info"]["parts"]["cron"] == {"ok": False, "why": "not read: trees section failed"}
    assert "listeners: ss: rc 1" in res.notes


def test_unreachable_doc_is_stored_with_failed_sections(tmp_path, store):
    cfg = config(tmp_path, store)
    fake = HostFake({("cat", "/etc/os-release"): TargetUnreachable("web1", "timeout")})
    inventory_host(store, cfg, cfg.hosts[0], fake, {})
    doc = docs.latest(store, "web1")
    assert doc["outcome"] == "did_not_run" and doc["sections"]["os"]["ok"] is False


def test_no_secret_in_doc_proposals_ledger_or_notes(tmp_path, store):
    """Crontab text, ExecStart arguments and nginx lines never leave the probes (0044)."""
    cfg = config(tmp_path, store)
    res = inventory_host(store, cfg, cfg.hosts[0], HostFake(), {"lab": FakeHv()})
    blob = json.dumps([docs.latest(store, "web1"), [(p.value, p.evidence) for p in
                       store.open_proposals()], [r.payload for r in store.ledger()], res.notes])  # fmt: skip
    for s in (CRON_SECRET, "SHOW_SENTINEL", "NGINX_SENTINEL", "--secret-arg"):
        assert s not in blob


def test_equal_values_are_not_reproposed(tmp_path, store):
    cfg = config(tmp_path, store)
    inventory_host(store, cfg, cfg.hosts[0], HostFake(), {"lab": FakeHv()})
    doc = copy.deepcopy(HOST)
    for key, p in _props(store).items():
        doc[key] = p.value
    store2 = Store(tmp_path / "s2.db")
    try:
        (tmp_path / "two").mkdir()
        cfg2 = config(tmp_path / "two", store2, doc)
        res = inventory_host(store2, cfg2, cfg2.hosts[0], HostFake(), {"lab": FakeHv()})
        assert res.proposal_ids == [] and store2.open_proposals() == []
    finally:
        store2.close()


def _proposal_only(tmp_path, store, doc):
    from autohotfix.inventory.run import proposed_hosts

    cfg = config(tmp_path, store)
    store.add_proposal("import", doc["id"], f"hosts[{doc['id']}]", doc, {"by": "alice"})
    ((hid, host, why),) = proposed_hosts(store, cfg)
    assert hid == doc["id"]
    assert why == "" and host is not None
    return cfg, host


def test_proposal_only_host_equal_os_is_not_reproposed(tmp_path, store):
    """The host proposal's own value is the merge base (decision 0054 r7)."""
    cfg, host = _proposal_only(tmp_path, store, {**HOST, "id": "h_new", "addr": "192.0.2.11"})
    inventory_host(store, cfg, host, HostFake(), {})
    paths = {p.path for p in store.open_proposals("h_new")}
    assert "hosts[h_new].os" not in paths and "hosts[h_new].units" in paths


def test_proposal_only_host_keeps_operator_unit_fields(tmp_path, store):
    mine = {"name": "app-web.service", "pickup": "graceful:kill -HUP 1",
            "health": [{"url": "https://app.example/healthz", "expect": 204}]}  # fmt: skip
    doc = {**HOST, "id": "h_new", "addr": "192.0.2.11", "units": [mine]}
    cfg, host = _proposal_only(tmp_path, store, doc)
    inventory_host(store, cfg, host, HostFake(), {})
    (p,) = [p for p in store.open_proposals("h_new") if p.path == "hosts[h_new].units"]
    units = {u["name"]: u for u in p.value}
    assert units["app-web.service"]["pickup"] == "graceful:kill -HUP 1"
    assert units["app-web.service"]["health"] == mine["health"]
    assert "site.service" in units


def test_inventory_doc_stores_importers(tmp_path, store):
    """decision 0058 r2: with trees and services both passed, the document lists every
    managed tree with its importing units (an empty list: none), and `latest_with_time`
    returns it with its zone-aware time."""
    cfg = config(tmp_path, store)
    inventory_host(store, cfg, cfg.hosts[0], HostFake(), {})
    at, doc = docs.latest_with_time(store, "web1")
    assert at.tzinfo is not None and doc == docs.latest(store, "web1")
    assert doc["importers"] == {"/srv/app": ["app-web.service"], "/srv/site": ["site.service"]}
    assert docs.latest_with_time(store, "web2") is None


def test_inventory_importers_list_a_tree_with_no_unit():
    """decision 0058 r2: a managed tree no unit imports is listed with []; an unmanaged one
    is not listed (the inventory cannot vouch for it)."""
    from autohotfix.inventory.run import importers_doc

    found = (trees.FoundTree("/srv/a", "pip", "o", "requirements.txt", True, ""),
             trees.FoundTree("/srv/b", "npm", "o", "package.json", True, ""),
             trees.FoundTree("/srv/c", "pip", "o", "requirements.txt", False, "no venv"))  # fmt: skip
    assert importers_doc(found, {"/srv/a": ("a.service",)}) == {"/srv/a": ["a.service"],
                                                               "/srv/b": []}  # fmt: skip


@pytest.mark.parametrize("broken", ["trees", "services"])
def test_inventory_doc_has_no_importers_when_a_section_failed(tmp_path, store, broken):
    """decision 0058 r2: trees or services failed: no `importers` key at all."""
    cfg = config(tmp_path, store)
    answers = host_answers()
    if broken == "trees":
        answers[tuple(trees.FIND)] = Result(2, b"", b"find: permission denied")
    else:
        answers[tuple(LIST)] = Result(1, b"", b"x")
    inventory_host(store, cfg, cfg.hosts[0], HostFake(answers), {})
    assert "importers" not in docs.latest(store, "web1")


def test_unreachable_doc_has_no_importers(tmp_path, store):
    """decision 0058 r2: a did_not_run inventory stores no importers."""
    cfg = config(tmp_path, store)
    fake = HostFake({("cat", "/etc/os-release"): TargetUnreachable("web1", "timeout")})
    inventory_host(store, cfg, cfg.hosts[0], fake, {})
    assert "importers" not in docs.latest(store, "web1")
