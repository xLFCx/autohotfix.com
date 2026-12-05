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
