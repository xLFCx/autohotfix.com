# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The claim code: shape, input rules, storage, consume and `board claim-reset` (decision 0078 r1)."""

from __future__ import annotations

import re
import stat

import pytest

from autohotfix._secret import SecretProblem
from autohotfix.board import auth, claim
from tests.test_cli_board import run

PW = "correct-horse-battery-example"
CODE = "7KQ4-M2X0"


@pytest.fixture(autouse=True)
def _as_board_user(monkeypatch):
    """claim-reset refuses uid 0 (R9); these tests stand in for the board user."""
    from autohotfix import _cli_board

    monkeypatch.setattr(_cli_board, "_getuid", lambda: 1000)


@pytest.fixture
def sdir(tmp_path):
    d = tmp_path / "secrets"
    d.mkdir(mode=0o700)
    return d


def test_new_code_shape_and_alphabet():
    codes = {claim.new_code() for _ in range(200)}
    assert len(codes) > 190  # random, not a constant
    for c in codes:
        assert re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}", c), c
        assert claim.normalise(c) == c
    assert claim.ALPHABET == "0123456789ABCDEFGHJKMNPQRSTVWXYZ" and len(set(claim.ALPHABET)) == 32
    assert claim.CLAIM_FILE == "board-claim"


@pytest.mark.parametrize(
    "typed", ["7kq4 m2x0", "7KQ4M2X0", "7KQ4-M2XO", " 7kq4-m2xo ", "7KQ4 - M2X0"]
)
def test_claim_input_normalised(sdir, typed):
    assert claim.normalise(typed) == CODE
    claim.write_claim(sdir, CODE)
    assert claim.check_claim(typed, claim.read_claim(sdir))


@pytest.mark.parametrize(
    "bad", ["7KQ4-M2X", "7KQ4-M2X00", "7KQ4-M2XU", "", "7KQ4_M2X0", "7KQ4-M2X٠", "ıKQ4-M2X0"]
)
def test_claim_input_refused(sdir, bad):
    assert claim.normalise(bad) is None
    claim.write_claim(sdir, CODE)
    assert not claim.check_claim(bad, claim.read_claim(sdir))


def test_i_and_l_read_as_one():
    assert claim.normalise("iL11-1111") == "1111-1111"


def test_write_read_modes_0600_and_hashed(sdir):
    claim.write_claim(sdir, CODE)
    path = sdir / claim.CLAIM_FILE
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    body = path.read_text()
    assert CODE not in body and CODE.replace("-", "") not in body
    stored = claim.read_claim(sdir)
    assert auth.valid_hash(stored) and stored == body.strip()
    assert not list(sdir.glob(".*tmp"))  # no temp file left


def test_read_absent_is_none_rejected_raises(sdir):
    assert claim.read_claim(sdir) is None
    claim.write_claim(sdir, CODE)
    (sdir / claim.CLAIM_FILE).chmod(0o644)
    with pytest.raises(SecretProblem):
        claim.read_claim(sdir)


def test_consume_writes_password_and_removes_claim(sdir):
    claim.write_claim(sdir, CODE)
    assert claim.consume(sdir, PW) is True
    assert not (sdir / claim.CLAIM_FILE).exists()
    assert auth.check_password(PW, auth.read_password(sdir))


def test_consume_short_password_keeps_claim(sdir):
    claim.write_claim(sdir, CODE)
    with pytest.raises(auth.PasswordTooShort):
        claim.consume(sdir, "short")
    assert (sdir / claim.CLAIM_FILE).exists()
    assert auth.read_password(sdir) is None


def test_claim_reset_cli_prints_code_removes_password(sdir, capsys):
    auth.write_password(sdir, PW)
    code, out, err = run(["board", "claim-reset", "--secrets-dir", str(sdir)], capsys)
    assert code == 0 and err == ""
    m = re.fullmatch(r"claim ([0-9A-Z]{4}-[0-9A-Z]{4})\n", out)
    assert m, out
    assert auth.read_password(sdir) is None
    assert claim.check_claim(m.group(1), claim.read_claim(sdir))
    # a second reset makes a new code; the old one stops working
    code, out2, _ = run(["board", "claim-reset", "--secrets-dir", str(sdir)], capsys)
    assert code == 0 and out2 != out
    assert not claim.check_claim(m.group(1), claim.read_claim(sdir))


def test_claim_reset_cli_refuses_one_line(tmp_path, capsys):
    code, out, err = run(
        ["board", "claim-reset", "--secrets-dir", str(tmp_path / "missing")], capsys
    )
    assert code == 2 and out == "" and err.count("\n") == 1 and "claim" in err
