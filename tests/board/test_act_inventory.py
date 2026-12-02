# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/inventory` and the Setup Inventory section (decision 0076 r1, r3, r5, r6, r7):
the board runs the CLI's per-host loop with the setup lock, the stop event and the deadline."""

from __future__ import annotations

import json
import threading

import pytest

from autohotfix import _cli_inventory, cli
from autohotfix.board import _act_import, _import_body, auth
from autohotfix.board import app as board_app
from autohotfix.state.init import init_state
from autohotfix.state.store import Store
from autohotfix.target.runner import TargetUnreachable
from tests.board._pages_env import NOW, PW, Client
from tests.engine.test_run import Env
from tests.inventory.test_run import CONN, HOST, HostFake, NetHv

HOST2 = {**HOST, "id": "web2", "addr": "192.0.2.12"}
NEW = {**HOST, "id": "h_1a2b3c4d", "addr": "192.0.2.13"}
SENTINEL = "198.51.100.77"
OK_TAIL = "; approve the proposals on Proposals"
LINE = (
    "Each host takes up to a few minutes; the board stops starting new hosts after 10 minutes. "
    "To run the hosts not started, untick the hosts that finished and submit again."
)


class BI:
    """A logged-in board with the serve flags (or not) and the CLI's inventory fakes wired."""

    def __init__(self, tmp_path, monkeypatch, *, flags=True, fresh=False, hosts=(HOST, HOST2),
                 proposal=False):  # fmt: skip
        tmp_path.mkdir(exist_ok=True)
        if fresh:
            self.cfg, self.state, self.keys = tmp_path / "cfg", tmp_path / "state.db", None
            init_state(self.state, "test", self.cfg)
            keys = tmp_path / "keys"
            keys.mkdir()
        else:
            (tmp_path / "e").mkdir()
            env = Env(tmp_path / "e", {"schema": 1, "hypervisors": [CONN], "hosts": list(hosts)})
            self.cfg, self.state, keys = env.cfg, env.state, env.keys
        self.keys = keys
        if proposal:
            s = Store(self.state)
            s.add_proposal("import", NEW["id"], f"hosts[{NEW['id']}]", NEW, {"by": "alice"})
            s.close()
            k = keys / f"host-{NEW['id']}.key"
            k.write_text("k")
            k.chmod(0o600)
        self.made: list[str] = []
        self.answers: dict[str, HostFake] = {}
        self.on_run: dict[str, object] = {}
        self.hv = NetHv()

        def runner(host, key, kh):
            assert key == keys / f"host-{host.id}.key" and kh == tmp_path / "kh"
            self.made.append(host.id)
            fake = self.answers.get(host.id) or HostFake()
            hook = self.on_run.get(host.id)
            if hook is not None:
                real = fake.run

                def run(argv, **kw):
                    hook()
                    return real(argv, **kw)

                fake.run = run
            return fake

        monkeypatch.setattr(_cli_inventory, "_make_runner", runner)
        monkeypatch.setattr(_cli_inventory, "_make_backend", lambda conn, d, kh: self.hv)
        self.sdir = tmp_path / "secrets"
        self.sdir.mkdir(mode=0o700)
        auth.write_password(self.sdir, PW)
        imp = board_app.ImportCfg(keys, tmp_path / "kh") if flags else None
        self.mono = [0.0]
        self.ctx = board_app.BoardCtx(
            self.cfg, self.state, self.sdir, lambda: NOW, auth.Sessions(lambda: NOW),
            importer=imp, monotonic=lambda: self.mono[0],
        )  # fmt: skip
        self.said: list[str] = []
        real_say = self.ctx.sessions.say
        self.ctx.sessions.say = lambda tok, text: (self.said.append(text), real_say(tok, text))
        self.c = Client(self.ctx)
        assert self.c.login()["status"] == 303
        self.bodies: list[str] = []

    @property
    def csrf(self) -> str:
        return self.ctx.sessions.get(self.c.cookies["ahf_session"]).csrf

    def form(self, hosts=("web1", "web2"), by="alex-example", reason="read the hosts"):
        return [("csrf", self.csrf), *(("host", h) for h in hosts), ("by", by),
                ("reason", reason)]  # fmt: skip

    def post(self, form):
        r = self.c.call("POST", "/act/inventory", form)
        self.bodies.append(r["body"])
        return r

    def setup(self, masked=False) -> str:
        q = {"QUERY_STRING": "mask=1"} if masked else None
        r = self.c.call("GET", "/setup", headers=q)
        assert r["status"] == 200
        return r["body"]

    def ledger(self, kind):
        s = Store(self.state)
        try:
            return [(r.host_id, r.payload) for r in s.ledger() if r.kind == kind]
        finally:
            s.close()

    def proposals(self, host):
        s = Store(self.state)
        try:
            return {p.path for p in s.open_proposals(host)}
        finally:
            s.close()


@pytest.fixture
def bi(tmp_path, monkeypatch):
    return BI(tmp_path, monkeypatch)


def _loc(r) -> str:
    return dict(r["headers"]).get("Location", "")


def _ok(bi, r, msg):
    assert r["status"] == 303 and _loc(r) == "/setup", r["body"]
    assert bi.said == [msg]
    assert not bi.ctx.import_busy.locked()


def _section(body: str) -> str:
    s = body[body.index("<h2>Inventory</h2>") :]
    return s[: s.index("<h2>", 4)] if "<h2>" in s[4:] else s


# --- enabling and the page -------------------------------------------------------------


def test_no_flags_404(tmp_path, monkeypatch):
    bi = BI(tmp_path, monkeypatch, flags=False)
    monkeypatch.setattr(_import_body, "read", lambda *a, **k: pytest.fail("body read"))
    r = bi.post(bi.form())
    assert r["status"] == 404 and bi.made == []
    assert bi.ledger("inventory_run") == [] and bi.ledger("board_inventory") == []
    body = bi.setup()
    assert "/act/inventory" not in body and "<h2>Inventory</h2>" not in body
    assert "unmask to run inventory" not in bi.setup(masked=True)


def test_no_config_version_refused_body_unread(tmp_path, monkeypatch):
    bi = BI(tmp_path, monkeypatch, fresh=True)
    assert not (bi.cfg / "v1.json").exists()
    monkeypatch.setattr(_import_body, "read", lambda *a, **k: pytest.fail("body read"))
    r = bi.post(bi.form())
    assert r["status"] == 303 and _loc(r) == "/setup"
    assert bi.said == [board_app.NOT_SET_UP_ACTION]
    assert bi.made == [] and bi.ledger("board_inventory") == []
    assert not bi.ctx.import_busy.locked()
    assert "<h2>Inventory</h2>" not in bi.setup()


def test_setup_section_unmasked(bi):
    sec = _section(bi.setup())
    assert 'action="/act/inventory"' in sec and 'name="csrf"' in sec
    assert 'type="checkbox" name="host" value="web1" checked> web1</label>' in sec
    assert 'type="checkbox" name="host" value="web2" checked> web2</label>' in sec
    assert sec.index('value="web1"') < sec.index('value="web2"')
    assert 'name="by"' in sec and 'name="reason"' in sec
    assert ">Run inventory</button>" in sec and LINE in sec
    assert "(proposed)" not in sec


def test_masked_has_no_form(bi):
    body = bi.setup(masked=True)
    assert "<p>unmask to run inventory</p>" in _section(body)
    assert "/act/inventory" not in body and 'name="host"' not in body


# --- fields ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kw,field",
    [({"hosts": ()}, "host"), ({"hosts": ("web1", "")}, "host"), ({"by": ""}, "by"),
     ({"reason": "  "}, "reason"), ({"reason": "a\nb"}, "reason")],
)  # fmt: skip
def test_no_host_400(bi, kw, field):
    r = bi.post(bi.form(**kw))
    assert r["status"] == 400 and f"bad request: {field}" in r["body"]
    assert bi.made == [] and bi.ledger("inventory_run") == [] and bi.ledger("board_inventory") == []


def test_unknown_host_400(bi):
    r = bi.post(bi.form(hosts=("web1", "nope-192.0.2.99")))
    assert r["status"] == 400 and "bad request: host" in r["body"]
    assert "nope" not in r["body"] and "192.0.2.99" not in r["body"]
    assert bi.made == [] and bi.ledger("inventory_run") == [] and bi.ledger("board_inventory") == []
    assert not bi.ctx.import_busy.locked()


def test_duplicate_host_400(bi):
    r = bi.post(bi.form(hosts=("web1", "web2", "web1")))
    assert r["status"] == 400 and "bad request: host" in r["body"]
    assert bi.made == [] and bi.ledger("inventory_run") == [] and bi.ledger("board_inventory") == []


# --- the run ---------------------------------------------------------------------------


def test_runs_ticked_hosts_in_config_order(tmp_path, monkeypatch, capsys):
    """Form order web2, web1: run in config order; per-host rows and proposals as the CLI's."""
    bi = BI(tmp_path / "b", monkeypatch)
    r = bi.post(bi.form(hosts=("web2", "web1")))
    _ok(bi, r, "inventory: 2 passed, 0 did not run, 0 not started" + OK_TAIL)
    assert bi.made == ["web1", "web2"]
    board_rows = bi.ledger("inventory_run")
    assert [h for h, _ in board_rows] == ["web1", "web2"]
    assert all(p["outcome"] == "passed" for _, p in board_rows)
    assert "hosts[web1].units" in bi.proposals("web1")
    ((host, row),) = bi.ledger("board_inventory")
    assert host is None
    assert row == {"by": "alex-example", "reason": "read the hosts", "via": "board",
                   "outcome": "ok", "passed": 2, "did_not_run": 0, "not_started": 0,
                   "hosts": ["web1", "web2"]}  # fmt: skip
    assert "board: inventory 2 passed 0 did_not_run 0 not_started\n" in capsys.readouterr().err
    # the CLI on a twin appliance writes the same per-host rows and proposals
    cli_env = BI(tmp_path / "c", monkeypatch)
    argv = ["inventory", "--state", str(cli_env.state), "--config-dir", str(cli_env.cfg),
            "--keys-dir", str(cli_env.keys), "--known-hosts", str(tmp_path / "c" / "kh"),
            "--secrets-dir", str(cli_env.sdir)]  # fmt: skip
    assert cli.main(argv) == 0
    capsys.readouterr()
    assert cli_env.ledger("inventory_run") == board_rows
    assert cli_env.ledger("board_inventory") == []
    for h in ("web1", "web2"):
        assert cli_env.proposals(h) == bi.proposals(h)


def test_many_ticked_ids_fit_the_body_limit(bi):
    """The inventory form reads up to IMPORT_MAX_BODY (32768), not 8192: 200 ticked 64-character
    ids (~14 KB) are read and checked (400 naming `host`: not targets), never a 413."""
    ids = [f"h{i:03d}" + "x" * 60 for i in range(200)]
    form = bi.form(hosts=ids)
    size = sum(len(k) + len(v) + 2 for k, v in form)
    assert 8192 < size < _import_body.IMPORT_MAX_BODY
    r = bi.post(form)
    assert r["status"] == 400 and "bad request: host" in r["body"]
    assert bi.made == [] and bi.ledger("board_inventory") == []


def test_one_ticked_host_only(bi):
    _ok(bi, bi.post(bi.form(hosts=("web2",))), "inventory: 1 passed, 0 did not run, "
        "0 not started" + OK_TAIL)  # fmt: skip
    assert bi.made == ["web2"] and [h for h, _ in bi.ledger("inventory_run")] == ["web2"]
    assert bi.ledger("board_inventory")[0][1]["hosts"] == ["web2"]


def test_proposal_only_host_offered_and_runs(tmp_path, monkeypatch):
    bi = BI(tmp_path, monkeypatch, proposal=True)
    sec = _section(bi.setup())
    label = 'value="h_1a2b3c4d" checked> h_1a2b3c4d (proposed)</label>'
    assert label in sec and sec.index('value="web2"') < sec.index('value="h_1a2b3c4d"')
    r = bi.post(bi.form(hosts=("h_1a2b3c4d", "web1", "web2")))
    _ok(bi, r, "inventory: 3 passed, 0 did not run, 0 not started" + OK_TAIL)
    assert bi.made == ["web1", "web2", "h_1a2b3c4d"]
    assert "hosts[h_1a2b3c4d].units" in bi.proposals("h_1a2b3c4d")
    assert sorted(p for p in (bi.cfg).glob("v*.json")) == [bi.cfg / "v1.json"]


def test_stop_midway_rest_not_started(bi):
    """Review Focus 1: the stop set during the first host; that host keeps its rows, the
    rest are not_started with no ledger row, the lock is free and the message says so."""
    bi.on_run["web1"] = bi.ctx.import_stop.set
    r = bi.post(bi.form())
    _ok(bi, r, "inventory: 1 passed, 0 did not run, 1 not started (web2)" + OK_TAIL)
    assert bi.made == ["web1"]
    assert [h for h, _ in bi.ledger("inventory_run")] == ["web1"]
    assert bi.proposals("web2") == set()
    ((_, row),) = bi.ledger("board_inventory")
    assert (row["passed"], row["did_not_run"], row["not_started"]) == (1, 0, 1)
    assert row["hosts"] == ["web1", "web2"]


def test_deadline_rest_not_started(bi):
    def late():
        bi.mono[0] = _act_import.DEADLINE_S + 1.0

    bi.on_run["web1"] = late
    r = bi.post(bi.form())
    _ok(bi, r, "inventory: 1 passed, 0 did not run, 1 not started (web2)" + OK_TAIL)
    assert bi.made == ["web1"] and [h for h, _ in bi.ledger("inventory_run")] == ["web1"]
    assert _act_import.DEADLINE_S == 600


def test_missing_key_is_per_host_not_a_stop(bi, monkeypatch):
    """Review Focus 3: a missing key file is that host's did_not_run; an unreadable Proxmox
    secret is a note on each host; neither stops the run, neither is a 500."""
    (bi.keys / "host-web1.key").unlink()
    f = bi.sdir / "proxmox-lab.token"
    f.write_text("hv-SENTINEL-91aa\n")
    f.chmod(0o644)
    monkeypatch.setattr(_cli_inventory, "_make_backend", _cli_inventory.backend_for)
    r = bi.post(bi.form())
    _ok(bi, r, "inventory: 1 passed, 1 did not run, 0 not started" + OK_TAIL)
    assert bi.made == ["web2"]
    rows = dict(bi.ledger("inventory_run"))
    assert rows["web1"]["outcome"] == "did_not_run" and rows["web2"]["outcome"] == "passed"
    assert rows["web2"]["notes_count"] >= 1
    ((_, row),) = bi.ledger("board_inventory")
    assert (row["passed"], row["did_not_run"], row["not_started"]) == (1, 1, 0)
    assert "hv-SENTINEL" not in json.dumps(bi.said) + json.dumps(row)


def test_busy_303_body_unread(bi, monkeypatch):
    held, release = threading.Event(), threading.Event()

    def hold():
        with bi.ctx.import_busy:
            held.set()
            release.wait(10)

    t = threading.Thread(target=hold)
    t.start()
    try:
        assert held.wait(10)
        monkeypatch.setattr(_import_body, "read", lambda *a, **k: pytest.fail("body read"))
        r = bi.post(bi.form())
    finally:
        release.set()
        t.join(10)
    assert r["status"] == 303 and _loc(r) == "/setup"
    assert bi.said == [_act_import.BUSY]
    assert bi.made == [] and bi.ledger("inventory_run") == []
    assert not bi.ctx.import_busy.locked()


def test_state_not_writable_did_not_run(bi, monkeypatch):
    from autohotfix.board import _act_inventory

    monkeypatch.setattr(_act_inventory, "check_state", lambda *a, **k: "boom")
    r = bi.post(bi.form())
    assert r["status"] == 303 and bi.said[0].startswith("inventory did not run: ")
    assert bi.made == [] and bi.ledger("board_inventory") == []


def test_no_address_in_message_log_row(tmp_path, monkeypatch, capsys):
    """0076 r7: a host whose failure quotes its address: the message, the log line, the
    board_inventory row and every response body hold no address."""
    bi = BI(tmp_path, monkeypatch, hosts=(HOST, {**HOST2, "addr": SENTINEL}))
    err = TargetUnreachable("web2", f"ssh: connect to host {SENTINEL} port 22: refused")
    bi.answers["web2"] = HostFake({("cat", "/etc/os-release"): err})
    bi.on_run["web2"] = bi.ctx.import_stop.set  # stop after web2 starts: nothing left to skip
    capsys.readouterr()
    r = bi.post(bi.form())
    _ok(bi, r, "inventory: 1 passed, 1 did not run, 0 not started" + OK_TAIL)
    bi.post(bi.form(hosts=(SENTINEL,)))  # a 400 body
    log = capsys.readouterr().err
    texts = {"said": "\n".join(bi.said), "log": log, "bodies": "\n".join(bi.bodies),
             "row": json.dumps(bi.ledger("board_inventory"))}  # fmt: skip
    for where, t in texts.items():
        assert SENTINEL not in t and "198.51.100" not in t, (where, t)
    assert SENTINEL not in _section(bi.setup(masked=True))
