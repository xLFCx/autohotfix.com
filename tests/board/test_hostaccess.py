# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host access on the board (launch review B3 / r6): the Home banner, the Setup section with the
line to paste, `POST /act/rekey` and `POST /act/forget_host_key`."""

from __future__ import annotations

import html as _html

import pytest

import tests.test_cli_import as tci
from autohotfix import _cli_import
from autohotfix.config.load import load_config
from autohotfix.discover.scan import fingerprint
from autohotfix.importer import known_hosts, rekey
from autohotfix.notify import alerts
from tests.board.test_act_import import BW, A, _loc
from tests.importer.test_install import OTHER, pub
from tests.test_cli_import import HOSTS, world  # noqa: F401

OLD_FROM = "198.51.100.7"  # tests.test_cli_import.CONN: the address the host saw at import
NEW_FROM = "198.51.100.8"


@pytest.fixture
def moved(world, tmp_path, monkeypatch):  # noqa: F811
    """A fresh board imports A from OLD_FROM; then the appliance's address became NEW_FROM."""
    b = BW(world, tmp_path, monkeypatch, fresh=True)
    r = b.post(b.form(A, more=[("approve_v1", "yes")]))
    assert r["status"] == 303, r["body"]
    b.said.clear()
    (b.host,) = load_config(world.cfg / "v1.json").hosts
    b.sess = world.sessions[A]
    monkeypatch.setattr(_cli_import, "_make_session", lambda lr, addr, u, c, kh: b.sess)
    monkeypatch.setattr(tci, "CONN", f"{NEW_FROM} 51234 {A} 22\n")
    b.ctx.own_addresses = lambda: frozenset({NEW_FROM})
    # Home's Open alerts reads the same addresses through the alert source's seam
    monkeypatch.setattr(alerts, "OWN_ADDRESSES", lambda: b.ctx.own_addresses())
    return b


def _get(b, path):
    path, _, q = path.partition("?")
    r = b.c.call("GET", path, headers={"QUERY_STRING": q})
    assert r["status"] == 200, r["body"]
    return _html.unescape(r["body"])


def _line(b, frm):
    key = (b.w.keys / f"host-{b.host.id}.key.pub").read_text().strip()
    return f'from="{frm}",restrict {key}'


def test_home_banner_names_the_cut_off_host_without_its_address(moved):
    body = _get(moved, "/")
    assert "The appliance's address changed since these hosts were imported" in body
    assert moved.host.id in body and "re-key each host" in body
    assert A not in body and OLD_FROM not in body and NEW_FROM not in body  # 0068 r7


def test_no_banner_while_the_address_still_matches(moved):
    moved.ctx.own_addresses = lambda: frozenset({OLD_FROM, NEW_FROM})
    assert "address changed" not in _get(moved, "/")


def test_banner_cannot_tell_when_the_addresses_cannot_be_read(moved):
    from autohotfix.importer.access import CannotRead

    def boom():
        raise CannotRead("cannot read this machine's addresses (DidNotRun)")

    moved.ctx.own_addresses = boom
    body = _get(moved, "/")
    assert "Cannot tell whether every imported host still accepts the appliance's key" in body


def test_setup_shows_the_exact_line_to_paste_and_the_recovery_forms(moved):
    body = _get(moved, "/setup")
    assert "<h2>Host access</h2>" in body and "address changed: re-key" in body
    assert f"<pre>{_line(moved, NEW_FROM)}</pre>" in body
    assert 'action="/act/rekey"' in body and 'name="confirm" value="yes" required' in body
    assert f'name="addr" value="{A}"' in body and f"Forget host key for {A}" in body
    masked = _get(moved, "/setup?mask=1")
    assert "unmask to see host access" in masked and NEW_FROM not in masked


def _rekey_form(b, **over):
    f = [("csrf", b.csrf), ("back", "/setup"), ("host", b.host.id), ("confirm", "yes"),
         ("password", tci.SECRET), ("key", ""), ("by", "alex-example"), ("reason", "moved")]  # fmt: skip
    drop = set(over.pop("drop", ()))
    return [(k, v) for k, v in f if k not in drop] + list(over.get("more", []))


def test_rekey_needs_the_explicit_confirmation(moved):
    before = moved.sess.ak.read_text()
    r = moved.c.call("POST", "/act/rekey", _rekey_form(moved, drop=["confirm"]))
    assert r["status"] == 400 and "bad request: confirm" in r["body"]
    assert moved.sess.ak.read_text() == before and moved.ledger(rekey.REKEYED) == []


def test_rekey_through_the_board_replaces_the_line_and_clears_the_banner(moved):
    ak = moved.sess.ak
    other_ah = f'from="{OLD_FROM}",restrict {pub(b"M" * 32, "h_99887766")}'
    ak.write_text(ak.read_text() + other_ah + "\n")
    r = moved.c.call("POST", "/act/rekey", _rekey_form(moved))
    assert r["status"] == 303 and _loc(r) == "/setup"
    (msg,) = moved.said
    assert (
        msg == f"re-key {moved.host.id}: done; its line now allows the appliance's current address"
    )
    assert ak.read_text() == f"{OTHER}\n{other_ah}\n{_line(moved, NEW_FROM)}\n"
    (row,) = moved.ledger(rekey.REKEYED)
    assert (row.payload["via"], row.payload["by"]) == ("board", "alex-example")
    assert "address changed" not in _get(moved, "/")


def test_rekey_refusal_names_the_reason(moved):
    moved.sess.ak.write_text(OTHER + "\n")  # the line is gone from the host
    r = moved.c.call("POST", "/act/rekey", _rekey_form(moved))
    assert r["status"] == 303
    (msg,) = moved.said
    assert msg.startswith(f"re-key {moved.host.id}: refused at rekey: no authorized_keys line")
    assert moved.sess.ak.read_text() == OTHER + "\n"
    (row,) = moved.ledger(rekey.FAILED)
    assert row.payload["step"] == "rekey"


def _forget(b, addr=A, **over):
    f = {"csrf": b.csrf, "back": "/setup", "addr": addr, "by": "alex-example", "reason": "rebuilt"}
    f.update(over)
    return [(k, v) for k, v in f.items() if v is not None]


def test_forget_host_key_removes_only_that_address(moved):
    kh = moved.w.kh
    other = f"192.0.2.50 ssh-ed25519 {pub().split()[1]}"
    kh.write_text(kh.read_text() + other + "\n")
    assert len(known_hosts.pinned(kh, A)) == 1
    r = moved.c.call("POST", "/act/forget_host_key", _forget(moved))
    assert r["status"] == 303 and _loc(r) == "/setup"
    assert kh.read_text() == other + "\n"
    (row,) = moved.ledger("host_key_forgotten")
    assert row.payload == {"addr": A, "removed": 1, "by": "alex-example", "reason": "rebuilt",
                           "via": "board"}  # fmt: skip
    (msg,) = moved.said
    assert msg.startswith("done: forgot 1 host key line(s) of ")
    # the next re-key shows the fingerprint to confirm, and pins it
    body = _get(moved, "/setup")
    assert f'name="fp" value="{fingerprint(HOSTS[A])}"' in body
    r = moved.c.call("POST", "/act/rekey", _rekey_form(moved, more=[("fp", fingerprint(HOSTS[A]))]))
    assert r["status"] == 303 and "done" in moved.said[-1], moved.said
    assert len(known_hosts.pinned(kh, A)) == 1


@pytest.mark.parametrize("case", ["no-csrf", "bad-csrf", "logged-out"])
def test_forget_host_key_needs_csrf_and_login(moved, case):
    kh = moved.w.kh
    before = kh.read_text()
    if case == "logged-out":
        r = moved.c.call("POST", "/act/forget_host_key", _forget(moved), cookies={})
        assert r["status"] == 303 and _loc(r) == "/login"
    else:
        r = moved.c.call("POST", "/act/forget_host_key",
                         _forget(moved, csrf=None if case == "no-csrf" else "x" * 43))  # fmt: skip
        assert r["status"] == 403
    assert kh.read_text() == before and moved.ledger("host_key_forgotten") == []


@pytest.mark.parametrize("addr", ["not-an-ip", "192.0.2.005", "::FFFF:192.0.2.5", ""])
def test_forget_host_key_bad_addr_is_400(moved, addr):
    r = moved.c.call("POST", "/act/forget_host_key", _forget(moved, addr=addr))
    assert r["status"] == 400 and "bad request: addr" in r["body"]


def test_forget_host_key_with_nothing_pinned_is_refused(moved):
    r = moved.c.call("POST", "/act/forget_host_key", _forget(moved, addr="192.0.2.99"))
    assert r["status"] == 303
    (msg,) = moved.said
    assert msg.startswith("refused: known_hosts has no host key for")
    assert moved.ledger("host_key_forgotten") == []


# ------------------------------------------------ fix round 1 (P27-2)

NAT_OWN = "203.0.113.9"


def test_setup_shows_the_paste_line_for_every_imported_host(moved):
    """I3 (a): not only a cut-off host: every imported host gets its exact line on Setup."""
    moved.ctx.own_addresses = lambda: frozenset({OLD_FROM})  # still matches: not cut off
    body = _get(moved, "/setup")
    assert f"<pre>{_line(moved, OLD_FROM)}</pre>" in body
    assert "address changed: re-key" not in body


def test_nat_host_is_through_nat_not_checked_and_never_alerted(moved):
    """I1: after a re-key behind NAT the host is never named cut off (banner, alert), Setup
    says through NAT: not checked and shows the line with the address the host sees."""
    moved.lr.prefsrc = NAT_OWN
    moved.c.call("POST", "/act/rekey", _rekey_form(moved))
    assert "done" in moved.said[-1], moved.said
    moved.ctx.own_addresses = lambda: frozenset({NAT_OWN})
    home = _get(moved, "/")
    assert "address changed" not in home and "appliance_address" not in home
    setup = _get(moved, "/setup")
    assert "through NAT: not checked" in setup
    assert f"<pre>{_line(moved, NEW_FROM)}</pre>" in setup


def test_rebuilt_host_forget_then_rekey_installs_its_line(moved):
    """I3 (b) through the board: Forget host key, then Re-key with the confirmed fingerprint."""
    moved.sess.ak.write_text(OTHER + "\n")  # reinstalled host: our line is gone
    r = moved.c.call("POST", "/act/rekey", _rekey_form(moved))
    assert r["status"] == 303 and "refused" in moved.said[-1]
    assert _line(moved, NEW_FROM) in moved.said[-1]  # the refusal quotes the line to paste
    moved.c.call("POST", "/act/forget_host_key", _forget(moved))
    fp = fingerprint(HOSTS[A])
    moved.c.call("POST", "/act/rekey", _rekey_form(moved, more=[("fp", fp)]))
    assert moved.said[-1].startswith(f"re-key {moved.host.id}: installed"), moved.said
    assert moved.sess.ak.read_text() == f"{OTHER}\n{_line(moved, NEW_FROM)}\n"
    assert moved.ledger(rekey.REKEYED)[-1].payload["installed"] is True


@pytest.mark.parametrize("case", ["no-csrf", "bad-csrf", "logged-out"])
def test_rekey_needs_csrf_and_login(moved, case):
    """M4 (the reviewer's PoC)."""
    before = moved.sess.ak.read_text()
    if case == "logged-out":
        r = moved.c.call("POST", "/act/rekey", _rekey_form(moved), cookies={})
        assert r["status"] == 303 and _loc(r) == "/login"
    else:
        f = _rekey_form(moved, drop=["csrf"]) + ([] if case == "no-csrf" else [("csrf", "x" * 43)])
        r = moved.c.call("POST", "/act/rekey", f)
        assert r["status"] == 403
    assert moved.sess.ak.read_text() == before and moved.ledger(rekey.REKEYED) == []


def test_rekey_is_404_without_the_serve_flags(moved):
    moved.ctx.importer = None
    assert moved.c.call("POST", "/act/rekey", _rekey_form(moved))["status"] == 404


def test_rekey_never_echoes_the_password(moved, capfd):
    moved.c.call("POST", "/act/rekey", _rekey_form(moved))
    out, err = capfd.readouterr()
    rows = [x.payload for x in moved.ledger(rekey.REKEYED) + moved.ledger(rekey.FAILED)]
    blob = out + err + " ".join(moved.said) + repr(rows) + _get(moved, "/setup")
    assert moved.said and tci.SECRET not in blob


def test_own_addresses_are_cached_for_10_seconds(moved):
    """M5: Home and Setup read `ip` at most once per 10 s."""
    from autohotfix.board import _hostaccess

    calls, t = [], [100.0]
    moved.ctx.own_addresses = None
    moved.ctx.monotonic = lambda: t[0]

    class LR:
        def run(self, argv, **kw):
            calls.append(argv)
            from autohotfix.target.runner import Result

            return Result(0, b"[]", b"")

    moved.ctx.make_localrunner = LR
    first = _hostaccess.own(moved.ctx)
    n = len(calls)
    t[0] += 9.9
    assert _hostaccess.own(moved.ctx) == first and len(calls) == n
    t[0] += 0.2
    _hostaccess.own(moved.ctx)
    assert len(calls) == 2 * n


def test_rekey_confirm_text_fits_replace_and_install():
    """G3 (c), p27 G5: the re-key confirmation also covers installing a missing line."""
    from autohotfix.board._act_rekey import CONFIRM

    assert "in place of its own autohotfix line" in CONFIRM and "none" in CONFIRM
