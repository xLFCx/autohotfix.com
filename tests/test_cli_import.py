# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix import` (decision 0053): fake ssh sessions and a fake local runner end to end."""

from __future__ import annotations

import base64
import io
import os
import struct
import sys
from pathlib import Path

import pytest

from autohotfix import _cli_import, cli
from autohotfix.config.load import load_config
from autohotfix.discover.banner import parse
from autohotfix.discover.scan import HostKey, Probe, fingerprint
from autohotfix.importer import LoginKey, Password
from autohotfix.localrun import LocalCall
from autohotfix.state import discovered
from autohotfix.state.init import init_state
from autohotfix.state.store import Store
from autohotfix.target.runner import Result
from tests.importer.test_facts import DEB12, ETH0
from tests.importer.test_install import OTHER, USER, ShRunner
from tests.importer.test_keygen import B64

SECRET = "pw-SENTINEL-c0ffee"
CONN = "198.51.100.7 51234 192.0.2.5 22\n"


def _blob(tag: bytes) -> bytes:
    kind = b"ssh-ed25519"
    return struct.pack(">I", len(kind)) + kind + struct.pack(">I", 32) + tag * 32


HOSTS = {"192.0.2.5": _blob(b"A"), "192.0.2.6": _blob(b"B")}


def _hk(addr: str) -> str:
    return f"{addr}={fingerprint(HOSTS[addr])}"


class Session(ShRunner):
    """A target session: the facts commands answer fixed text, the install scripts run for real."""

    def __init__(self, tmp, addr):
        super().__init__(tmp)
        self.addr, self.user = addr, USER
        (self.home / ".ssh").mkdir(mode=0o700)
        self.ak.write_text(OTHER + "\n")

    def run(self, argv, **kw):
        if argv == ["id", "-u"]:
            return Result(0, b"0\n", b"")
        if argv == ["cat", "/etc/os-release"]:
            return Result(0, DEB12.encode(), b"")
        if argv == ["ip", "-o", "link"]:
            return Result(0, ETH0.encode(), b"")
        return super().run(argv, **kw)

    def ssh_connection(self):
        return Result(0, CONN.encode(), b"")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


class LocalFake:
    """ssh-keyscan, ssh-keygen and the verify ssh, keyed by what each call asks for."""

    def __init__(self, verify_uid="0\n"):
        self.calls: list[LocalCall] = []
        self.verify_uid = verify_uid
        self.prefsrc: str | None = None  # None: no NAT, the address the host sees (CONN)

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        self.calls.append(LocalCall(list(argv), stdin, timeout, env, pass_fds))
        if argv[:4] == ["ip", "-j", "route", "get"]:  # the appliance's own source address (I1)
            src = self.prefsrc or CONN.split()[0]
            return Result(0, f'[{{"dst":"{argv[4]}","prefsrc":"{src}"}}]'.encode(), b"")
        if argv[0] == "ssh-keyscan":
            a = argv[-1]
            b64 = base64.b64encode(HOSTS[a]).decode()
            return Result(0, f"{a} ssh-ed25519 {b64}\n".encode(), b"")
        if argv[0] == "ssh-keygen":
            f, c = argv[argv.index("-f") + 1], argv[argv.index("-C") + 1]
            Path(f).write_text("PRIVATE\n")
            os.chmod(f, 0o600)
            Path(f + ".pub").write_text(f"ssh-ed25519 {B64} {c}\n")
            return Result(0, b"", b"")
        assert argv[0] == "ssh"  # the verify with the new key
        return Result(0, self.verify_uid.encode(), b"")


@pytest.fixture
def world(tmp_path, monkeypatch):
    state = tmp_path / "state.db"
    init_state(state, "test", tmp_path / "cfg")  # `autohotfix init` (C1): no hand-seeded row
    s = Store(state)
    probe = Probe(True, True, parse(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"))
    for addr, blob in HOSTS.items():
        discovered.upsert(s, addr, probe, (HostKey("ssh-ed25519", fingerprint(blob)),), None)
    s.close()
    w = type("W", (), {})()
    w.state, w.tmp, w.lr, w.sessions, w.creds = state, tmp_path, LocalFake(), {}, []
    w.cfg, w.keys, w.kh = tmp_path / "cfg", tmp_path / "keys", tmp_path / "known_hosts"

    def make_session(lr, addr, user, cred, kh):
        w.creds.append(cred)
        assert kh.exists() and oct(kh.parent.stat().st_mode & 0o777) == "0o700"
        w.sessions[addr] = Session(tmp_path / f"t-{addr}", addr)
        (tmp_path / f"t-{addr}").mkdir(exist_ok=True)
        return w.sessions[addr]

    monkeypatch.setattr(_cli_import, "_make_localrunner", lambda: w.lr)
    monkeypatch.setattr(_cli_import, "_make_session", make_session)
    w.argv = lambda *addrs, extra=(): [
        "import", "--state", str(state), "--config-dir", str(w.cfg), "--keys-dir", str(w.keys),
        "--known-hosts", str(w.kh), "--tz", "UTC", "--user", USER, "--by", "alice",
        *[x for a in addrs for x in ("--host-key", _hk(a))], *extra, *addrs,
    ]  # fmt: skip
    return w


def _stdin(monkeypatch, text=SECRET + "\n"):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(text.encode())))


def _ledger(state, kind):
    s = Store(state)
    try:
        return [r for r in s.ledger() if r.kind == kind]
    finally:
        s.close()


def _mk(tmp, addr):
    (tmp / f"t-{addr}").mkdir(exist_ok=True)


def test_import_cli_end_to_end_fake(world, monkeypatch, capsys):
    """decision 0053: one host imported; its id is printed and v1 holds it."""
    _stdin(monkeypatch)
    for a in HOSTS:
        _mk(world.tmp, a)
    assert cli.main(world.argv("192.0.2.5", extra=["--password-stdin"])) == 0
    out = capsys.readouterr().out
    cfg = load_config(world.cfg / "v1.json")
    (h,) = cfg.hosts
    assert out.strip() == f"{h.id} 192.0.2.5 imported (v1)"
    assert (world.keys / f"host-{h.id}.key").exists()
    (row,) = _ledger(world.state, "host_imported")
    assert row.payload["host"] == h.id and "key_sha256" in row.payload
    assert bytes(world.creds[0].value) == bytes(len(SECRET))  # wiped


def test_import_refused_exit_2_names_step(world, monkeypatch, capsys):
    """decision 0053: a refusal before any write exits 2 and names the step."""
    _stdin(monkeypatch)
    argv = world.argv("192.0.2.5", extra=["--password-stdin"])
    argv[argv.index("--host-key") + 1] = "192.0.2.5=SHA256:" + "A" * 43
    assert cli.main(argv) == 2
    err = capsys.readouterr().err
    assert "192.0.2.5: refused at step host_key" in err
    assert not (world.cfg / "v1.json").exists()
    (row,) = _ledger(world.state, "host_import_failed")
    assert row.payload["step"] == "host_key"


def test_import_two_hosts_one_credential_v1_has_both(world, monkeypatch, capsys):
    _stdin(monkeypatch)
    for a in HOSTS:
        _mk(world.tmp, a)
    assert cli.main(world.argv("192.0.2.5", "192.0.2.6", extra=["--password-stdin"])) == 0
    cfg = load_config(world.cfg / "v1.json")
    assert sorted(h.addr for h in cfg.hosts) == ["192.0.2.5", "192.0.2.6"]
    assert len(capsys.readouterr().out.strip().splitlines()) == 2
    assert len(world.creds) == 2 and world.creds[0] is world.creds[1]
    assert len(_ledger(world.state, "host_imported")) == 2


def test_import_one_refused_one_ok_writes_v1_with_one(world, monkeypatch, capsys):
    _stdin(monkeypatch)
    for a in HOSTS:
        _mk(world.tmp, a)
    argv = world.argv("192.0.2.5", "192.0.2.6", extra=["--password-stdin"])
    argv[argv.index("--host-key") + 1] = "192.0.2.5=SHA256:" + "A" * 43
    assert cli.main(argv) == 2
    cap = capsys.readouterr()
    assert "192.0.2.5: refused at step host_key" in cap.err and "192.0.2.6" in cap.out
    assert [h.addr for h in load_config(world.cfg / "v1.json").hosts] == ["192.0.2.6"]


def test_import_failure_after_install_exits_1(world, monkeypatch, capsys):
    """decision 0053: the key was installed and the verify failed (undo ran): exit 1."""
    _stdin(monkeypatch)
    _mk(world.tmp, "192.0.2.5")
    world.lr.verify_uid = "1000\n"  # the verify ssh answers the wrong uid
    assert cli.main(world.argv("192.0.2.5", extra=["--password-stdin"])) == 1
    err = capsys.readouterr().err
    assert "step verify" in err and "the installed line was removed" in err
    assert not (world.cfg / "v1.json").exists() and list(world.keys.iterdir()) == []


@pytest.mark.parametrize("case", ["missing", "duplicate", "extra", "malformed"])
def test_import_addr_without_host_key_is_usage_error(world, monkeypatch, capsys, case):
    """decision 0053: the --host-key mapping is checked before any call: argparse-style exit 2."""
    _stdin(monkeypatch)
    base = world.argv("192.0.2.5", extra=["--password-stdin"])
    fp = fingerprint(HOSTS["192.0.2.5"])
    argv = {
        "missing": base[: base.index("--host-key")] + base[base.index("--host-key") + 2 :],
        "duplicate": [*base, "--host-key", f"::ffff:192.0.2.5={fp}"],
        "extra": [*base, "--host-key", _hk("192.0.2.6")],
        "malformed": [*base, "--host-key", "192.0.2.6"],
    }[case]
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code == 2
    assert world.lr.calls == [] and "autohotfix:" in capsys.readouterr().err


def test_import_password_stdin_not_echoed_or_logged(world, monkeypatch, capsys):
    """decision 0044: the password reaches the session as a wiped bytearray and appears
    nowhere: not stdout, not stderr, not the state DB (ledger included), not the local calls."""
    _stdin(monkeypatch)
    _mk(world.tmp, "192.0.2.5")
    seen = []
    real = _cli_import._make_session

    def spy(lr, addr, user, cred, kh):
        assert isinstance(cred, Password) and bytes(cred.value) == SECRET.encode()
        seen.append(cred)
        return real(lr, addr, user, cred, kh)

    monkeypatch.setattr(_cli_import, "_make_session", spy)
    argv = world.argv("192.0.2.5", extra=["--password-stdin"])
    assert cli.main(argv) == 0
    cap = capsys.readouterr()
    assert SECRET not in cap.out + cap.err and SECRET not in repr(seen[0])
    assert bytes(seen[0].value) == bytes(len(SECRET))  # zeroed
    blob = b"".join(p.read_bytes() for p in world.tmp.glob("state.db*"))
    assert SECRET.encode() not in blob
    assert SECRET not in repr([c.argv for c in world.lr.calls])


def test_import_wipes_password_when_interrupted(world, monkeypatch):
    _stdin(monkeypatch)
    _mk(world.tmp, "192.0.2.5")
    seen = []

    def boom(lr, addr, user, cred, kh):
        seen.append(cred)
        raise KeyboardInterrupt

    monkeypatch.setattr(_cli_import, "_make_session", boom)
    assert cli.main(world.argv("192.0.2.5", extra=["--password-stdin"])) == 130
    assert bytes(seen[0].value) == bytes(len(SECRET))
    assert _ledger(world.state, "host_import_failed") == []  # nothing was installed


def test_ctrl_c_on_the_next_host_reports_the_installed_one(world, monkeypatch, capsys):
    """Minor 7a: host 1's key is installed and waits for the v1 write when Ctrl-C hits host
    2: host 1 gets host_import_failed and the removal steps, exit 130, no v1 (decision 0053)."""
    _stdin(monkeypatch)
    for a in HOSTS:
        _mk(world.tmp, a)
    real = _cli_import._make_session

    def second_interrupts(lr, addr, user, cred, kh):
        if addr == "192.0.2.6":
            raise KeyboardInterrupt
        return real(lr, addr, user, cred, kh)

    monkeypatch.setattr(_cli_import, "_make_session", second_interrupts)
    assert cli.main(world.argv("192.0.2.5", "192.0.2.6", extra=["--password-stdin"])) == 130
    err = capsys.readouterr().err
    (row,) = _ledger(world.state, "host_import_failed")
    hid = next(world.keys.glob("host-h_*.key")).name[5:-4]
    assert row.payload["addr"] == "192.0.2.5" and row.payload["step"] == "write"
    why = row.payload["why"]
    assert why.startswith("interrupted (Ctrl-C); the key SHA256:") and "is still installed on " \
        f"192.0.2.5 for user {USER}. To remove it: on the host, delete the authorized_keys " \
        f"line commented autohotfix-{hid}; then forget the host key of 192.0.2.5" in why  # fmt: skip
    assert f"192.0.2.5: refused at step write: {why}\n" in err
    assert err.endswith("autohotfix: interrupted\n") and SECRET not in err
    assert not (world.cfg / "v1.json").exists()


def test_ctrl_c_after_the_install_reports_the_current_host(world, monkeypatch, capsys):
    """Minor 7a: Ctrl-C while the session closes, after this host's key was installed."""
    _stdin(monkeypatch)
    _mk(world.tmp, "192.0.2.5")

    class ClosesInterrupted(Session):
        def __exit__(self, *exc):
            if exc[0] is None:
                raise KeyboardInterrupt

    def closes_interrupted(lr, addr, user, cred, kh):
        return ClosesInterrupted(world.tmp / f"t-{addr}", addr)

    monkeypatch.setattr(_cli_import, "_make_session", closes_interrupted)
    assert cli.main(world.argv("192.0.2.5", extra=["--password-stdin"])) == 130
    (row,) = _ledger(world.state, "host_import_failed")
    assert row.payload["why"].startswith("interrupted (Ctrl-C); the key SHA256:")
    assert "is still installed on 192.0.2.5" in row.payload["why"]


def test_import_unexpected_error_is_one_line_no_secret(world, monkeypatch, capsys):
    _stdin(monkeypatch)

    def boom(lr, addr, user, cred, kh):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(_cli_import, "_make_session", boom)
    assert cli.main(world.argv("192.0.2.5", extra=["--password-stdin"])) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and SECRET not in err and "RuntimeError" in err


def test_import_login_key_is_not_read(world, monkeypatch):
    k = world.tmp / "login.key"
    k.write_text("x")
    _mk(world.tmp, "192.0.2.5")
    assert cli.main(world.argv("192.0.2.5", extra=["--login-key", str(k)])) == 0
    assert world.creds == [LoginKey(k)]


def test_import_with_config_makes_proposals(world, monkeypatch, capsys):
    """decision 0053 r7: with a config each host is a hosts[<id>] proposal; ids are printed."""
    from autohotfix import approve

    s = Store(world.state)
    host = {"id": "web1", "addr": "192.0.2.50", "ssh_user": "root", "os": "debian-12",
            "windows": {"tz": "UTC"}}  # fmt: skip
    approve.bootstrap(world.cfg, {"schema": 1, "hosts": [host]}, "op", s)
    s.close()
    _stdin(monkeypatch)
    _mk(world.tmp, "192.0.2.5")
    assert cli.main(world.argv("192.0.2.5", extra=["--password-stdin"])) == 0
    s = Store(world.state)
    (p,) = s.open_proposals()
    s.close()
    assert capsys.readouterr().out.strip() == f"{p.host_id} 192.0.2.5 imported (proposal {p.id})"
    assert p.path == f"hosts[{p.host_id}]" and not (world.cfg / "v2.json").exists()


def _boom(*a, **k):
    raise OSError(5, "disk on fire")


def _assert_removal_instructions(err, addr, world):
    assert addr in err and "SHA256:" in err and "autohotfix-h_" in err
    assert "authorized_keys" in err and f"in {world.keys} are no longer used" in err
    assert str(world.kh) in err and "Forget host key" in err
    assert "Traceback" not in err


def test_import_config_mode_commit_failure_after_verify_exits_1(world, monkeypatch, capsys):
    """decision 0053 r6: a proposal write that fails after the key was verified is a failure
    after a write: exit 1, and the message says how to remove what was installed."""
    from autohotfix import approve

    s = Store(world.state)
    host = {"id": "web1", "addr": "192.0.2.50", "ssh_user": "root", "os": "debian-12",
            "windows": {"tz": "UTC"}}  # fmt: skip
    approve.bootstrap(world.cfg, {"schema": 1, "hosts": [host]}, "op", s)
    s.close()
    _stdin(monkeypatch)
    _mk(world.tmp, "192.0.2.5")
    monkeypatch.setattr(_cli_import.write, "commit", _boom)
    assert cli.main(world.argv("192.0.2.5", extra=["--password-stdin"])) == 1
    _assert_removal_instructions(capsys.readouterr().err, "192.0.2.5", world)
    (row,) = _ledger(world.state, "host_import_failed")
    assert row.payload["step"] == "write" and _ledger(world.state, "host_imported") == []


def test_import_final_v1_write_failure_exits_1(world, monkeypatch, capsys):
    """decision 0053 r7: the v1 write fails after every key was installed: exit 1 and
    removal instructions for each host."""
    _stdin(monkeypatch)
    for a in HOSTS:
        _mk(world.tmp, a)
    monkeypatch.setattr(_cli_import.write, "commit", _boom)
    assert cli.main(world.argv("192.0.2.5", "192.0.2.6", extra=["--password-stdin"])) == 1
    err = capsys.readouterr().err
    _assert_removal_instructions(err, "192.0.2.5", world)
    assert "192.0.2.6" in err and "see the undo result" not in err
    assert _ledger(world.state, "host_imported") == []


def test_import_invalid_doc_is_refused_before_install(world, monkeypatch, capsys):
    """decision 0053 r7: a doc the config builder rejects is refused BEFORE any write."""
    _stdin(monkeypatch)
    _mk(world.tmp, "192.0.2.5")
    real = _cli_import.write.host_doc
    monkeypatch.setattr(
        _cli_import.write, "host_doc", lambda *a, **k: {**real(*a, **k), "ssh_user": "bad user"}
    )
    assert cli.main(world.argv("192.0.2.5", extra=["--password-stdin"])) == 2
    assert "step write" in capsys.readouterr().err
    assert world.sessions["192.0.2.5"].ak.read_text() == OTHER + "\n"
    assert not any(c.argv[0] == "ssh-keygen" for c in world.lr.calls)
    assert list(world.keys.iterdir()) == []


def test_import_ledger_failure_is_reported(world, monkeypatch, capsys):
    _stdin(monkeypatch)
    argv = world.argv("192.0.2.5", extra=["--password-stdin"])
    argv[argv.index("--host-key") + 1] = "192.0.2.5=SHA256:" + "A" * 43
    monkeypatch.setattr(_cli_import.write, "ledger_failed", _boom)
    assert cli.main(argv) == 2
    assert "ledger row failed: OSError" in capsys.readouterr().err


def test_rejecting_an_imported_host_prints_how_to_remove_its_key(world, monkeypatch, capsys):
    """Minor 7b: into an existing config the host is a hosts[<id>] proposal whose evidence
    records the removal facts; rejecting it prints the steps (the key stays installed)."""
    for a in HOSTS:
        _mk(world.tmp, a)
    _stdin(monkeypatch)
    assert cli.main(world.argv("192.0.2.5", extra=["--password-stdin"])) == 0
    _stdin(monkeypatch)
    assert cli.main(world.argv("192.0.2.6", extra=["--password-stdin"])) == 0
    hid, _, _, _, pid = capsys.readouterr().out.splitlines()[-1].split()
    s = Store(world.state)
    try:
        ev = s.get_proposal(int(pid[:-1])).evidence
    finally:
        s.close()
    sha = ev["key_sha256"]
    assert ev["addr"] == "192.0.2.6" and ev["key_comment"] == f"autohotfix-{hid}"
    assert ev["keys_dir"] == str(world.keys) and ev["known_hosts"] == str(world.kh)
    assert cli.main(["proposals", "reject", "--state", str(world.state), "--by", "alice",
                     pid[:-1]]) == 0  # fmt: skip
    assert capsys.readouterr().out == (
        f"rejected 1 proposal(s)\nproposal {pid[:-1]}: the key {sha} is still installed on "
        f"192.0.2.6 for user {USER}. To remove it: on the host, delete the authorized_keys "
        f"line commented autohotfix-{hid}; then forget the host key of 192.0.2.6 (the board's "
        f"Setup page: Forget host key; without the board, remove its lines from {world.kh}). "
        f"The key files host-{hid}.key(.pub) in {world.keys} are no longer used\n"
    )
