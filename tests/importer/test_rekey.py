# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Re-keying an imported host after the appliance's address changed (launch review B3, decision
0053 as amended 2026-12-05): exactly the host's own line is replaced, nothing else."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import tests.test_cli_import as tci
from autohotfix import cli
from autohotfix.config.load import load_config
from autohotfix.discover.scan import fingerprint
from autohotfix.importer import ImportRefused, Password, known_hosts, rekey
from autohotfix.state.store import Store
from tests.importer.test_install import OTHER, pub
from tests.test_cli_import import HOSTS, SECRET, _ledger, _mk, _stdin, world  # noqa: F401

A = "192.0.2.5"
OLD_FROM, NEW_FROM = "198.51.100.7", "198.51.100.8"
OTHER_AH = f'from="{OLD_FROM}",restrict {pub(b"M" * 32, "h_99887766")}'


@pytest.fixture
def imported(world, monkeypatch, capsys):  # noqa: F811
    """One host imported through the real CLI from OLD_FROM; then the appliance moved."""
    _stdin(monkeypatch)
    for a in HOSTS:
        _mk(world.tmp, a)
    assert cli.main(world.argv(A, extra=["--password-stdin"])) == 0
    capsys.readouterr()
    (host,) = load_config(world.cfg / "v1.json").hosts
    sess = world.sessions[A]
    monkeypatch.setattr(tci, "CONN", f"{NEW_FROM} 51234 {A} 22\n")
    w = SimpleNamespace(world=world, host=host, sess=sess, lr=world.lr)
    w.make = lambda lr, addr, user, cred, kh: sess
    return w


def _go(w, wanted=None, extra=None):
    s = Store(w.world.state)
    try:
        return rekey.rekey(
            w.lr, s, w.host, Password(bytearray(SECRET.encode())), wanted, w.world.keys,
            w.world.kh, w.make, extra,
        )  # fmt: skip
    finally:
        s.close()


def _line(w, frm):
    key = (w.world.keys / f"host-{w.host.id}.key.pub").read_text().strip()
    return f'from="{frm}",restrict {key}'


def test_rekey_replaces_only_the_hosts_own_line(imported):
    """B3: same id, same key, the new from=; the other lines (another person's key, a comment,
    another autohotfix id) are byte-for-byte kept, and a ledger row records it."""
    w = imported
    ak = w.sess.ak
    ak.write_text(f"# keep me\n{OTHER}\n{_line(w, OLD_FROM)}\n{OTHER_AH}\n")
    got = _go(w, extra={"by": "alex", "reason": "moved", "via": "board"})
    assert got.changed and got.old_removed
    assert ak.read_text() == f"# keep me\n{OTHER}\n{OTHER_AH}\n{_line(w, NEW_FROM)}\n"
    (row,) = _ledger(w.world.state, rekey.REKEYED)
    assert row.host_id == w.host.id
    p = row.payload
    assert (p["from_addr"], p["old_from_addr"], p["changed"]) == (NEW_FROM, OLD_FROM, True)
    assert (p["by"], p["reason"], p["via"]) == ("alex", "moved", "board")


def test_rekey_twice_is_idempotent(imported):
    w = imported
    _go(w)
    text = w.sess.ak.read_text()
    got = _go(w)
    assert not got.changed and w.sess.ak.read_text() == text
    rows = _ledger(w.world.state, rekey.REKEYED)
    assert [r.payload["changed"] for r in rows] == [True, False]


@pytest.mark.parametrize("case", ["missing", "ambiguous", "other-key", "other-options"])
def test_rekey_refuses_missing_or_ambiguous_line(imported, case):
    """B3: no line, two lines, or a line that is not the appliance's: refused, nothing changed."""
    w = imported
    mine = _line(w, OLD_FROM)
    body = {
        "missing": f"{OTHER}\n",
        "ambiguous": f"{mine}\n{OTHER}\n{_line(w, '198.51.100.9')}\n",
        "other-key": f'from="{OLD_FROM}",restrict {pub(b"Z" * 32, w.host.id)}\n',
        "other-options": mine.replace(",restrict", ",restrict,pty") + "\n",
    }[case]
    w.sess.ak.write_text(body)
    with pytest.raises(ImportRefused) as e:
        _go(w)
    assert e.value.step == "rekey" and "nothing was changed" in e.value.why
    assert w.sess.ak.read_text() == body
    (row,) = _ledger(w.world.state, rekey.FAILED)
    assert row.payload["step"] == "rekey"
    assert _ledger(w.world.state, rekey.REKEYED) == []


def test_rekey_failed_verify_puts_the_old_line_back(imported):
    w = imported
    w.lr.verify_uid = "1000\n"  # the new key logs in as someone else
    before = w.sess.ak.read_text()
    with pytest.raises(ImportRefused) as e:
        _go(w)
    assert e.value.step == "verify" and "the new line was removed again" in e.value.why
    assert w.sess.ak.read_text() == before


def test_rekey_with_a_forgotten_host_key_pins_the_chosen_fingerprint(imported):
    """R4: after Forget host key, the re-key needs the person's fingerprint and pins it."""
    w = imported
    pinned = known_hosts.pinned(w.world.kh, A)
    assert len(pinned) == 1
    assert known_hosts.forget(w.world.kh, A) == 1
    with pytest.raises(ImportRefused) as e:
        _go(w)
    assert e.value.step == "host_key" and "choose its fingerprint" in e.value.why
    _go(w, wanted=fingerprint(HOSTS[A]))
    assert known_hosts.pinned(w.world.kh, A) == pinned


def test_rekey_refuses_a_fingerprint_while_a_key_is_pinned(imported):
    w = imported
    with pytest.raises(ImportRefused) as e:
        _go(w, wanted=fingerprint(HOSTS[A]))
    assert e.value.step == "host_key" and "forget it first" in e.value.why


def test_rekey_refuses_without_the_appliance_key(imported):
    w = imported
    (w.world.keys / f"host-{w.host.id}.key.pub").unlink()
    with pytest.raises(ImportRefused) as e:
        _go(w)
    assert "no usable key" in e.value.why and e.value.did_not_run


# ------------------------------------------------ fix round 1 (P27-2): I2 control chars, M2, I3, I1


@pytest.mark.parametrize("sep", ["\r", "\x0c", "\x0b", "\x1c", "\x1e", "\x85"])
def test_a_line_with_a_control_character_is_refused_and_kept(imported, sep):
    """I2: `str.splitlines()` used to drop the \\r of a CRLF line (and split on \\x0b \\x0c
    \\x1c-\\x1e \\x85), so the remove of that exact line was "absent" yet the board said done and
    the old line stayed active. Now the line is read as it is and refused, nothing changed."""
    w = imported
    body = (_line(w, OLD_FROM) + sep + "\n").encode()
    w.sess.ak.write_bytes(body)
    with pytest.raises(ImportRefused) as e:
        _go(w)
    assert e.value.step == "rekey" and "nothing was changed" in e.value.why
    assert "control character" in e.value.why
    assert w.sess.ak.read_bytes() == body
    assert _ledger(w.world.state, rekey.REKEYED) == []


def test_old_line_absent_at_remove_is_not_reported_removed(imported, monkeypatch):
    """I2: remove() answering "absent" is old_removed false with a note, never "removed"."""
    from autohotfix.importer import install

    w = imported
    real = install.remove
    old = _line(w, OLD_FROM)
    monkeypatch.setattr(
        install, "remove", lambda s, u, ln: "absent" if ln == old else real(s, u, ln)
    )
    got = _go(w)
    assert got.changed and not got.old_removed and "was not there" in got.note
    (row,) = _ledger(w.world.state, rekey.REKEYED)
    assert row.payload["old_removed"] is False


def test_a_half_done_rekey_resumes_at_the_remove(imported):
    """M2: {old, exactly the new line} (an earlier re-key added the new line and stopped) is not
    "ambiguous": the next re-key proves the new line and removes the old one."""
    w = imported
    w.sess.ak.write_text(f"{OTHER}\n{_line(w, OLD_FROM)}\n{_line(w, NEW_FROM)}\n")
    got = _go(w)
    assert got.changed and got.old_removed
    assert w.sess.ak.read_text() == f"{OTHER}\n{_line(w, NEW_FROM)}\n"
    (row,) = _ledger(w.world.state, rekey.REKEYED)
    assert row.payload["resumed"] is True


def test_missing_line_refusal_shows_the_line_to_paste(imported):
    """I3: with no line and no confirmed fingerprint the refusal quotes the exact line."""
    w = imported
    w.sess.ak.write_text(f"{OTHER}\n")
    with pytest.raises(ImportRefused) as e:
        _go(w)
    assert _line(w, NEW_FROM) in e.value.why and "nothing was changed" in e.value.why
    assert w.sess.ak.read_text() == f"{OTHER}\n"


def test_rebuilt_host_forget_then_rekey_with_fingerprint_installs_the_line(imported):
    """I3 (r6 case: reinstalled host, its line gone): after Forget host key, a re-key that
    carries the confirmed fingerprint installs the same id/key with the current from=."""
    w = imported
    w.sess.ak.write_text(f"{OTHER}\n")
    assert known_hosts.forget(w.world.kh, A) == 1
    got = _go(w, wanted=fingerprint(HOSTS[A]))
    assert got.changed and got.installed
    assert w.sess.ak.read_text() == f"{OTHER}\n{_line(w, NEW_FROM)}\n"
    (row,) = _ledger(w.world.state, rekey.REKEYED)
    assert row.payload["installed"] is True and row.payload["old_from_addr"] is None
    assert len(known_hosts.pinned(w.world.kh, A)) == 1


def test_rekey_records_the_appliances_own_source_address(imported):
    """I1: the row records `appliance_addr` (ip route get <host>: prefsrc) beside from_addr."""
    w = imported
    w.lr.prefsrc = "203.0.113.9"  # the host sees NEW_FROM: NAT
    _go(w)
    (row,) = _ledger(w.world.state, rekey.REKEYED)
    assert (row.payload["from_addr"], row.payload["appliance_addr"]) == (NEW_FROM, "203.0.113.9")


def test_import_records_the_appliances_own_source_address(imported):
    (row,) = _ledger(imported.world.state, "host_imported")
    assert row.payload["appliance_addr"] == OLD_FROM == row.payload["from_addr"]


def test_nat_host_is_not_named_cut_off_after_a_rekey(imported):
    """I1, the reviewer's PoC: a host that sees the appliance through NAT recorded the NAT
    address and stayed "cut off" forever, a re-key recording the NAT address again."""
    from autohotfix.importer import access

    w = imported
    w.lr.prefsrc = "203.0.113.9"  # the appliance's own address; the host sees NEW_FROM
    assert _go(w).changed
    cfg = load_config(w.world.cfg / "v1.json")
    s = Store(w.world.state)
    try:
        assert access.mismatched(cfg, s, frozenset({"203.0.113.9"})) == []
        assert access.state(access.recorded(s)[w.host.id], {"203.0.113.9"}) == "nat"
    finally:
        s.close()


# --- G3 re-review parked minors (p27 G5 H) -----------------------------------------------------


@pytest.mark.parametrize("shape", ["extra-token", "renamed-comment"])
@pytest.mark.parametrize("confirmed", [False, True])
def test_a_line_with_our_key_in_another_shape_is_seen_and_refused(imported, shape, confirmed):
    """(a): a line that carries the appliance's key but is not the shape it installed (a word
    after the comment, or another comment) is SEEN, never reported as "none": refused with the
    exact line to put in its place, nothing changed, never a second line (with or without a
    confirmed fingerprint)."""
    w = imported
    mine = _line(w, OLD_FROM)
    body = {
        "extra-token": f"{OTHER}\n{mine} extra\n",
        "renamed-comment": f"{OTHER}\n{mine.rsplit(' ', 1)[0]} my-old-key\n",
    }[shape]
    w.sess.ak.write_text(body)
    wanted = None
    if confirmed:
        assert known_hosts.forget(w.world.kh, A) == 1
        wanted = fingerprint(HOSTS[A])
    with pytest.raises(ImportRefused) as e:
        _go(w, wanted=wanted)
    assert "nothing was changed" in e.value.why and _line(w, NEW_FROM) in e.value.why
    assert "is commented" not in e.value.why  # never "it had none"
    assert w.sess.ak.read_text() == body
    assert _ledger(w.world.state, rekey.REKEYED) == []


def test_install_mode_runs_the_imports_privilege_check(imported, monkeypatch):
    """(b): installing a missing line is an import of a configured host: the login user must
    still be root or have NOPASSWD: ALL sudo (facts.privilege), else refused, nothing written."""
    from autohotfix.target.runner import Result

    w = imported
    w.sess.ak.write_text(f"{OTHER}\n")
    assert known_hosts.forget(w.world.kh, A) == 1
    real = w.sess.run

    def run(argv, **kw):
        if argv == ["id", "-u"]:
            return Result(0, b"1000\n", b"")
        if argv[:2] == ["sudo", "-n"]:
            return Result(1, b"", b"sudo: a password is required\n")
        return real(argv, **kw)

    monkeypatch.setattr(w.sess, "run", run)
    with pytest.raises(ImportRefused) as e:
        _go(w, wanted=fingerprint(HOSTS[A]))
    assert e.value.step == "privilege" and "sudo" in e.value.why
    assert w.sess.ak.read_text() == f"{OTHER}\n"
    assert _ledger(w.world.state, rekey.REKEYED) == []
