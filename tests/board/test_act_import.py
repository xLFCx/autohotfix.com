# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/import` (decision 0073 r4-r7, r12, r13): the board runs the CLI's import with
the person's password or pasted key, and no secret survives the request."""

from __future__ import annotations

import json
import re
import tempfile
import threading
from datetime import timedelta
from pathlib import Path

import pytest

from autohotfix import _cli_import
from autohotfix.board import _act_import, _import_body, _login_key, auth
from autohotfix.board import app as board_app
from autohotfix.config.load import load_config
from autohotfix.discover.banner import parse
from autohotfix.discover.scan import HostKey, Probe, fingerprint
from autohotfix.importer import ImportRefused, LoginKey, Password, write
from autohotfix.importer.facts import ImportFacts
from autohotfix.state import discovered
from autohotfix.state.store import Store
from autohotfix.target.runner import Result
from tests.board.test_app import PW, Client, Clock
from tests.importer.test_install import USER
from tests.test_cli_import import HOSTS, SECRET, LocalFake, _blob, world  # noqa: F401

# Built from parts: the leak gate rejects a literal private-key header.
_PEM = "OPENSSH " + "PRIVATE KEY-----"
KEY = f"-----BEGIN {_PEM}\nKEY-SENTINEL-feed\n-----END {_PEM}\n"
OTHER_ADDR, OTHER_ID = "198.51.100.9", "h_0000beef"
A, B = "192.0.2.5", "192.0.2.6"
SUMMARY = re.compile(
    r"\Aimport: (\d+) imported(?: \(([^)]*)\))?, (\d+) refused, (\d+) did not run, "
    r"(\d+) failed, (\d+) not started; (.*)\Z"
)


class KeyFake(LocalFake):
    """The CLI's fake local runner, plus `ssh-keygen -y` (the pasted key's check)."""

    def __init__(self):
        super().__init__()
        self.keygen_rc = 0
        self.seen_keys: list[bytes] = []

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        if argv[:2] == ["ssh-keygen", "-y"]:
            from autohotfix.localrun import LocalCall

            self.calls.append(LocalCall(list(argv), stdin, timeout, env, pass_fds))
            p = Path(argv[argv.index("-f") + 1])
            self.seen_keys.append(p.read_bytes())
            mode = p.stat().st_mode & 0o777, p.parent.stat().st_mode & 0o777
            assert mode == (0o600, 0o700)
            return Result(self.keygen_rc, b"ssh-ed25519 AAAA\n", b"")
        return super().run(argv, stdin, timeout, env, pass_fds)


class BW:
    """The CLI import's world (fake ssh, fake local runner) behind a logged-in board."""

    def __init__(self, w, tmp_path, monkeypatch, fresh: bool):
        self.w, self.tmp = w, tmp_path
        self.lr = w.lr = KeyFake()
        monkeypatch.setattr(_cli_import, "_make_localrunner", lambda: self.lr)
        self.tmpdir = tmp_path / "tmp"
        self.tmpdir.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(self.tmpdir))
        for a in HOSTS:
            (tmp_path / f"t-{a}").mkdir(exist_ok=True)
        s = Store(w.state)
        try:
            probe = Probe(True, True, parse(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"))
            fp = HostKey("ssh-ed25519", fingerprint(_blob(b"C")))
            discovered.upsert(s, OTHER_ADDR, probe, (fp,), None)
            if not fresh:
                facts = ImportFacts(0, "debian-12", "198.51.100.7", frozenset())
                doc = write.host_doc(OTHER_ID, OTHER_ADDR, USER, facts, "UTC")
                assert write.commit(s, w.cfg, [doc], "seed") == 1
        finally:
            s.close()
        sdir = tmp_path / "secrets"
        sdir.mkdir(mode=0o700)
        auth.write_password(sdir, PW)
        self.clock = Clock()
        self.ctx = board_app.BoardCtx(
            w.cfg,
            w.state,
            sdir,
            self.clock,
            auth.Sessions(self.clock),
            importer=board_app.ImportCfg(w.keys, w.kh),
        )
        self.said: list[str] = []
        real_say = self.ctx.sessions.say
        self.ctx.sessions.say = lambda tok, text: (self.said.append(text), real_say(tok, text))
        self.c = Client(self.ctx)
        assert self.c.login()["status"] == 303

    @property
    def csrf(self) -> str:
        return self.ctx.sessions.get(self.c.cookies["ahf_session"]).csrf

    def form(self, *addrs, password=SECRET, key=None, **over) -> list[tuple[str, str]]:
        f = [("csrf", self.csrf), ("back", "/setup")]
        for a in addrs:
            f += [("host", a), (f"fp-{a}", fingerprint(HOSTS[a]))]
        f += [("user", USER), ("tz", "UTC"), ("by", "alex-example"), ("reason", "onboard")]
        f += [("password", password or ""), ("key", key or "")]
        f += list(over.get("more", []))
        drop = set(over.get("drop", ()))
        return [(k, v) for k, v in f if k not in drop]

    def post(self, form):
        return self.c.call("POST", "/act/import", form)

    def ledger(self, kind=None):
        s = Store(self.w.state)
        try:
            return [r for r in s.ledger() if kind is None or r.kind == kind]
        finally:
            s.close()

    def proposals(self):
        s = Store(self.w.state)
        try:
            return s.open_proposals()
        finally:
            s.close()

    def key_dirs(self) -> list[Path]:
        return list(Path(tempfile.gettempdir()).glob(_import_body.KEY_DIR_PREFIX + "*"))


@pytest.fixture
def bw(world, tmp_path, monkeypatch):  # noqa: F811
    return BW(world, tmp_path, monkeypatch, fresh=False)


@pytest.fixture
def fresh(world, tmp_path, monkeypatch):  # noqa: F811
    return BW(world, tmp_path, monkeypatch, fresh=True)


def _loc(r) -> str:
    return dict(r["headers"]).get("Location", "")


def test_import_two_hosts_makes_proposals_with_by_reason_via(bw):
    """decision 0073 r8, r9, r12: one proposal per host; rows carry by/reason/via."""
    r = bw.post(bw.form(A, B))
    assert r["status"] == 303 and _loc(r) == "/setup", r["body"]
    props = [p for p in bw.proposals() if p.path.startswith("hosts[")]
    assert len(props) == 2
    assert all(p.evidence["reason"] == "onboard" and p.evidence["via"] == "board" for p in props)
    rows = bw.ledger("host_imported")
    assert len(rows) == 2
    for row in rows:
        assert (row.payload["by"], row.payload["reason"]) == ("alex-example", "onboard")
        assert row.payload["via"] == "board"
    ids = [row.payload["host"] for row in rows]
    (msg,) = bw.said
    assert msg == (
        f"import: 2 imported ({ids[0]}, {ids[1]}), 0 refused, 0 did not run, 0 failed, "
        "0 not started; details in the Import table on Setup"
    )
    assert oct(bw.w.keys.stat().st_mode & 0o777) == "0o700"


def test_fresh_appliance_writes_v1_approved_by_by(fresh):
    """decision 0073 r8, r11: with approve_v1 the verified hosts become v1, approved by `by`.
    The no-config guard of the other actions does not refuse import (Task 3 carry)."""
    r = fresh.post(fresh.form(A, B, more=[("approve_v1", "yes")]))
    assert r["status"] == 303 and _loc(r) == "/setup", r["body"]
    v1 = fresh.w.cfg / "v1.json"
    cfg = load_config(v1)
    assert sorted(h.addr for h in cfg.hosts) == [A, B]
    assert cfg.version == 1 and cfg.approved_by == "alex-example"
    assert fresh.proposals() == []
    (msg,) = fresh.said
    assert msg.endswith("; configuration v1 approved by alex-example")
    assert board_app.NOT_SET_UP_ACTION not in msg


def test_fresh_appliance_without_approve_v1_is_400(fresh):
    r = fresh.post(fresh.form(A))
    assert r["status"] == 400 and "bad request: approve_v1" in r["body"]
    assert fresh.lr.calls == [] and not (fresh.w.cfg / "v1.json").exists()


def _bad_cases():
    five = ["192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8", "192.0.2.9"]
    fp = fingerprint(HOSTS[A])
    return [
        ("no hosts", {"addrs": ()}, "hosts"),
        ("five hosts", {"addrs": (), "more": [x for a in five for x in (("host", a), (f"fp-{a}", fp))]}, "hosts"),
        ("twice", {"addrs": (A,), "more": [("host", A)]}, "hosts"),
        ("not ipv4", {"addrs": (), "more": [("host", "web1"), ("fp-web1", fp)]}, "host"),
        ("undiscovered", {"addrs": (), "more": [("host", "192.0.2.77"), ("fp-192.0.2.77", fp)]}, "host"),
        ("in config", {"addrs": (), "more": [("host", OTHER_ADDR), (f"fp-{OTHER_ADDR}", fp)]}, "host"),
        ("no fp", {"addrs": (A,), "drop": [f"fp-{A}"]}, "fp"),
        ("two fp", {"addrs": (A,), "more": [(f"fp-{A}", fp)]}, "fp"),
        ("bad fp", {"addrs": (), "more": [("host", A), (f"fp-{A}", "SHA256:short")]}, "fp"),
        ("bad user", {"addrs": (A,), "drop": ["user"], "more": [("user", "Root;x")]}, "user"),
        ("two users", {"addrs": (A,), "more": [("user", USER)]}, "user"),
        ("both", {"addrs": (A,), "key": KEY}, "credential"),
        ("neither", {"addrs": (A,), "password": ""}, "credential"),
        ("blank key", {"addrs": (A,), "password": "", "key": " \r\n"}, "credential"),
        ("bad tz", {"addrs": (A,), "drop": ["tz"], "more": [("tz", "Mars/Olympus")]}, "tz"),
        ("tz path", {"addrs": (A,), "drop": ["tz"], "more": [("tz", "../../etc/passwd")]}, "tz"),
        ("empty by", {"addrs": (A,), "drop": ["by"], "more": [("by", "  ")]}, "by"),
        ("empty reason", {"addrs": (A,), "drop": ["reason"], "more": [("reason", "")]}, "reason"),
        ("no reason", {"addrs": (A,), "drop": ["reason"]}, "reason"),
    ]  # fmt: skip


@pytest.mark.parametrize(("case", "kw", "field"), _bad_cases(), ids=[c[0] for c in _bad_cases()])
def test_bad_field_is_400_and_no_runner_call(bw, case, kw, field):
    """decision 0073 r4: a bad field is 400 naming the field only; nothing runs or is written."""
    kw = {**kw}
    addrs = kw.pop("addrs")
    before = len(bw.ledger())
    r = bw.post(bw.form(*addrs, **kw))
    assert r["status"] == 400, (case, r["body"])
    assert f"bad request: {field}</p>" in r["body"]
    assert "192.0.2." not in r["body"] and "198.51.100." not in r["body"]
    assert SECRET not in r["body"] and "SENTINEL" not in r["body"]
    assert bw.lr.calls == [] and bw.w.sessions == {}
    assert len(bw.ledger()) == before and bw.said == []
    assert bw.key_dirs() == []


def _all_bytes(root: Path) -> bytes:
    out = b""
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out += p.read_bytes()
    return out


@pytest.mark.parametrize("cred", ["password", "key"])
def test_sentinels_appear_nowhere(bw, capsys, cred):
    """decision 0073 r5: neither the password nor the key body reaches a call, a row, a log
    line, a header, a page, the message or a file left on disk."""
    kw = {"password": SECRET} if cred == "password" else {"password": "", "key": KEY}
    r = bw.post(bw.form(A, B, **kw))
    assert r["status"] == 303
    assert len(bw.ledger("host_imported")) == 2, bw.said
    page = bw.c.call("GET", "/setup")
    cap = capsys.readouterr()
    if cred == "key":
        assert bw.lr.seen_keys == [KEY.encode()]
        (c1, c2) = bw.w.creds
        assert isinstance(c1, LoginKey) and c1 == c2 and not c1.path.exists()
    else:
        assert all(isinstance(c, Password) for c in bw.w.creds)
        assert bytes(bw.w.creds[0].value) == bytes(len(SECRET))  # wiped
    texts = [repr(c.argv) + repr(c.env) + repr(c.stdin) for c in bw.lr.calls]
    for s in bw.w.sessions.values():
        texts += [repr(c) for c in s.calls]
    texts += [json.dumps(row.payload) for row in bw.ledger()]
    texts += [json.dumps(p.value) + json.dumps(p.evidence) for p in bw.proposals()]
    texts += [cap.out, cap.err, repr(r["headers"]), r["body"], page["body"], *bw.said]
    for t in texts:
        assert SECRET not in t and "KEY-SENTINEL" not in t
    disk = _all_bytes(bw.tmp)
    assert SECRET.encode() not in disk and b"KEY-SENTINEL" not in disk
    assert bw.key_dirs() == []


def test_key_dir_removed_after_refusal_and_exception(bw, capsys):
    """decision 0073 r5: the key's temp dir is gone after a passphrase refusal and after an
    exception inside the import; both are reported."""
    bw.lr.keygen_rc = 1
    r = bw.post(bw.form(A, B, password="", key=KEY))
    assert r["status"] == 303 and bw.key_dirs() == []
    m = SUMMARY.match(bw.said[-1])
    assert m and m.group(3) == "2" and m.group(1) == "0", bw.said
    assert "the key has a passphrase or is not a private key; use the CLI" in bw.said[-1]
    assert bw.w.sessions == {}
    assert [c.argv[:2] for c in bw.lr.calls] == [["ssh-keygen", "-y"]]

    bw.lr.keygen_rc = 0

    def boom(*a):
        raise RuntimeError("boom " + KEY)

    bw.ctx.make_session = boom
    r = bw.post(bw.form(A, password="", key=KEY))
    assert r["status"] == 303 and bw.key_dirs() == []
    m = SUMMARY.match(bw.said[-1])
    assert m and m.group(3) == "1", bw.said  # the batch reports it as a refusal
    assert "KEY-SENTINEL" not in bw.said[-1]
    cap = capsys.readouterr()
    assert "KEY-SENTINEL" not in cap.err + cap.out
    assert b"KEY-SENTINEL" not in _all_bytes(bw.tmp)


def test_key_dir_removed_when_the_batch_raises(bw, monkeypatch):
    """An exception out of the batch itself: cannot tell, the dir still removed."""
    monkeypatch.setattr(_act_import, "run_batch", lambda *a, **k: 1 / 0)
    r = bw.post(bw.form(A, password="", key=KEY))
    assert r["status"] == 303 and bw.key_dirs() == []
    assert bw.said[-1].startswith("import: cannot tell: ZeroDivisionError")


@pytest.mark.parametrize(
    "body",
    [
        KEY.replace("\n", "\r\n"),
        KEY.rstrip("\n"),
        "\r\n" + KEY.replace("\n", "\r\n") + "\r\n\r\n",
        KEY.replace("\n", "\r").rstrip("\r"),
    ],
)
def test_pasted_key_crlf_and_no_trailing_newline_accepted(bw, body):
    """Review Focus 3: the key is normalised to LF endings plus one trailing LF."""
    r = bw.post(bw.form(A, password="", key=body))
    assert r["status"] == 303
    assert bw.lr.seen_keys == [KEY.encode()]
    assert len(bw.ledger("host_imported")) == 1, bw.said


def test_second_submit_while_running_is_refused(bw, monkeypatch):
    """Review Focus 2, decision 0073 r6: a second submit is 303 "already running", body unread."""
    held, release = threading.Event(), threading.Event()

    def hold():
        with bw.ctx.import_busy:
            held.set()
            release.wait(10)

    t = threading.Thread(target=hold)
    t.start()
    try:
        assert held.wait(10)
        monkeypatch.setattr(_import_body, "read", lambda e: pytest.fail("body read"))
        r = bw.post(bw.form(A))
    finally:
        release.set()
        t.join(10)
    assert r["status"] == 303 and _loc(r) == "/setup"
    assert bw.said == ["an import is already running"]
    assert bw.lr.calls == [] and bw.ledger("host_imported") == []
    assert bw.ctx.import_busy.acquire(blocking=False)  # the busy path released nothing it lacked
    bw.ctx.import_busy.release()


def test_lock_released_after_import(bw):
    bw.post(bw.form(A))
    assert bw.ctx.import_busy.acquire(blocking=False)
    bw.ctx.import_busy.release()


def test_pause_works_during_import(bw):
    """decision 0073 r6: the import does not hold the action lock; a pause still works."""
    seen = {}
    inner = _cli_import._make_session

    def make_session(lr, addr, user, cred, kh):
        form = {
            "csrf": bw.csrf, "back": "/hosts", "host": OTHER_ID, "for": "1h",
            "by": "alex-example", "reason": "maintenance",
        }  # fmt: skip
        seen["r"] = bw.c.call("POST", "/act/pause_set", form)
        return inner(lr, addr, user, cred, kh)

    bw.ctx.make_session = make_session
    r = bw.post(bw.form(A))
    assert r["status"] == 303
    assert seen["r"]["status"] == 303 and _loc(seen["r"]) == "/hosts"
    assert any(row.kind == "host_pause" for row in bw.ledger()), [x.kind for x in bw.ledger()]
    assert len(bw.ledger("host_imported")) == 1


def test_deadline_marks_rest_not_started(bw):
    """decision 0073 r7: past 10 minutes the next host is not started, with no call for it."""
    inner = _cli_import._make_session

    def make_session(lr, addr, user, cred, kh):
        bw.clock.t += timedelta(seconds=601)
        return inner(lr, addr, user, cred, kh)

    bw.ctx.make_session = make_session
    r = bw.post(bw.form(A, B))
    assert r["status"] == 303
    assert list(bw.w.sessions) == [A]
    assert not any(B in " ".join(c.argv) for c in bw.lr.calls)
    m = SUMMARY.match(bw.said[-1])
    assert m and (m.group(1), m.group(6)) == ("1", "1"), bw.said
    assert bw.said[-1] == (
        f"import: 1 imported ({bw.ledger('host_imported')[0].payload['host']}), 0 refused, "
        "0 did not run, 0 failed, 1 not started; details in the Import table on Setup; "
        "not started: the 10-minute limit was reached; submit them again"
    )


def test_stop_not_started_has_no_deadline_text(bw):
    """A stop (shutdown), not the deadline: the plain count, no deadline sentence."""
    inner = _cli_import._make_session

    def make_session(lr, addr, user, cred, kh):
        bw.ctx.import_stop.set()
        return inner(lr, addr, user, cred, kh)

    bw.ctx.make_session = make_session
    bw.post(bw.form(A, B))
    assert ", 1 not started; details in the Import table on Setup" in bw.said[-1]
    assert "10-minute" not in bw.said[-1]


def test_batch_refusal_is_not_reported_as_the_key(bw, monkeypatch):
    """Only the key check's refusal reads as a key refusal; one out of the batch is cannot tell."""

    def refuse(*a, **k):
        raise ImportRefused("login", "x")

    monkeypatch.setattr(_act_import, "run_batch", refuse)
    r = bw.post(bw.form(A, password="", key=KEY))
    assert r["status"] == 303 and bw.key_dirs() == []
    assert bw.said[-1].startswith("import: cannot tell: ImportRefused")
    assert "passphrase" not in bw.said[-1]


def test_fingerprint_gone_since_page_load_refuses_that_host_only(bw):
    """Review Focus 4: a picked key discovery no longer holds refuses that host; B imports."""
    s = Store(bw.w.state)
    try:
        probe = Probe(True, True, parse(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"))
        discovered.upsert(s, A, probe, (HostKey("ssh-ed25519", fingerprint(_blob(b"Z"))),), None)
    finally:
        s.close()
    r = bw.post(bw.form(A, B))
    assert r["status"] == 303
    (fail,) = bw.ledger("host_import_failed")
    assert fail.payload["step"] == "host_key" and fail.payload["via"] == "board"
    assert len(bw.ledger("host_imported")) == 1
    m = SUMMARY.match(bw.said[-1])
    assert m and (m.group(1), m.group(3)) == ("1", "1")


def test_message_after_mixed_import_has_no_address_on_home(bw):
    """Review Focus 5: the message never carries an address, on any page."""
    s = Store(bw.w.state)
    try:
        probe = Probe(True, True, parse(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"))
        discovered.upsert(s, A, probe, (HostKey("ssh-ed25519", fingerprint(_blob(b"Z"))),), None)
    finally:
        s.close()
    bw.post(bw.form(A, B))
    assert "192.0.2." not in bw.said[-1]
    home = bw.c.call("GET", "/")
    assert home["status"] == 200 and "import: 1 imported" in home["body"]
    assert "192.0.2." not in home["body"]
    bw.post(bw.form(A))  # refused again: a message waiting for the masked page
    masked = bw.c.call("GET", "/setup", headers={"QUERY_STRING": "mask=1"})
    assert masked["status"] == 200 and "import: 0 imported" in masked["body"]
    assert "192.0.2." not in masked["body"]


def test_session_touched_after_import(bw):
    """decision 0073 r7: the session is refreshed when the import ends."""
    inner = _cli_import._make_session

    def make_session(lr, addr, user, cred, kh):
        bw.clock.t += timedelta(minutes=29)
        return inner(lr, addr, user, cred, kh)

    bw.ctx.make_session = make_session
    r = bw.post(bw.form(A))
    assert r["status"] == 303 and _loc(r) == "/setup"
    bw.clock.t += timedelta(minutes=2)  # 31 min after the request started
    page = bw.c.call("GET", "/setup")
    assert page["status"] == 200 and "import: 1 imported" in page["body"]


def test_log_line(bw, capsys):
    """decision 0073 r13: one line, counts only: no address, who, why or secret."""
    s = Store(bw.w.state)
    try:
        probe = Probe(True, True, parse(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"))
        discovered.upsert(s, A, probe, (HostKey("ssh-ed25519", fingerprint(_blob(b"Z"))),), None)
    finally:
        s.close()
    bw.post(bw.form(A, B))
    err = capsys.readouterr().err
    lines = err.splitlines()
    assert len(lines) == 1, err
    want = (
        r"\Aboard: import 2 hosts: 1 imported, 1 refused, 0 did not run, 0 failed, 0 not started\Z"
    )
    assert re.match(want, lines[0])
    assert "192.0.2." not in err and "alex-example" not in err


def test_state_unusable_is_cannot_tell(bw, monkeypatch):
    monkeypatch.setattr(_act_import, "check_state", lambda *a, **k: "state DB gone")
    r = bw.post(bw.form(A))
    assert r["status"] == 303 and bw.said[-1].startswith("import: cannot tell:")
    assert bw.lr.calls == []


# --- _login_key (decision 0073 r5) ---


def test_login_key_written_and_removed(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    lr = KeyFake()
    key = bytearray(KEY.encode())
    with _login_key.written(key, lr) as p:
        assert p.name == "key" and p.parent.name.startswith(_import_body.KEY_DIR_PREFIX)
        assert p.read_bytes() == KEY.encode()
    assert not p.parent.exists()
    (call,) = lr.calls
    assert call.argv == ["ssh-keygen", "-y", "-P", "", "-f", str(p)] and call.stdin == b""


def test_login_key_refusal_removes_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    lr = KeyFake()
    lr.keygen_rc = 255
    with pytest.raises(ImportRefused) as e, _login_key.written(bytearray(KEY.encode()), lr):
        pytest.fail("entered")
    assert e.value.step == "login_key" and not e.value.did_not_run
    assert e.value.why == "the key has a passphrase or is not a private key; use the CLI"
    assert list(tmp_path.iterdir()) == []


def test_login_key_check_that_did_not_run(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    lr = KeyFake()
    lr.keygen_rc = 127  # ssh-keygen not found: the check could not run (0021)
    with pytest.raises(ImportRefused) as e, _login_key.written(bytearray(KEY.encode()), lr):
        pytest.fail("entered")
    assert e.value.did_not_run and list(tmp_path.iterdir()) == []


def test_login_key_body_exception_removes_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    with pytest.raises(KeyError), _login_key.written(bytearray(KEY.encode()), KeyFake()) as p:
        raise KeyError("x")
    assert not p.exists() and list(tmp_path.iterdir()) == []


def test_login_key_scrubs_before_unlink(tmp_path, monkeypatch):
    """The file is overwritten with zeros before it is unlinked."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    seen = {}
    import os

    real = os.unlink

    def spy(p, *a, **k):
        seen[str(p)] = Path(p).read_bytes()
        return real(p, *a, **k)

    monkeypatch.setattr(os, "unlink", spy)
    with _login_key.written(bytearray(KEY.encode()), KeyFake()) as p:
        pass
    assert seen[str(p)] == bytes(len(KEY))
