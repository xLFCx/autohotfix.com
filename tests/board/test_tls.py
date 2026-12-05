# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`board tls-init` / `board tls-show` and `board/tls.py` (decision 0077 r1)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import ssl
import stat
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from autohotfix import _cli_board, cli
from autohotfix.board import tls
from autohotfix.localrun import FakeLocalRunner, LocalCall, SubprocessRunner
from autohotfix.target.runner import Result

NOW = datetime(2026, 12, 2, 3, 4, 5, tzinfo=UTC)
STAMP = "20261202T030405Z"

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl absent")

_IP_ADDR = json.dumps(
    [
        {
            "ifname": "lo",
            "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}],
        },
        {
            "ifname": "eth0",
            "addr_info": [{"family": "inet", "local": "192.0.2.7", "prefixlen": 24}],
        },
    ]
).encode()
_IP_ARGV = ["ip", "-j", "-4", "addr"]


class Recording:
    """Pass-through to the real SubprocessRunner; keeps every argv/stdin/env it saw."""

    def __init__(self, ip_out: bytes | None = None) -> None:
        self.calls: list[LocalCall] = []
        self._real = SubprocessRunner()
        self._ip_out = ip_out

    def run(self, argv, stdin=b"", timeout=30.0, env=None, pass_fds=()):
        self.calls.append(LocalCall(list(argv), stdin, timeout, env, pass_fds))
        if argv[:1] == ["ip"] and self._ip_out is not None:
            return Result(0, self._ip_out, b"")
        return self._real.run(argv, stdin, timeout, env, pass_fds)


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def _openssl_text(crt: Path) -> str:
    return subprocess.run(
        ["openssl", "x509", "-in", str(crt), "-noout", "-text"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def _key_body_lines(key: Path) -> list[str]:
    return [ln for ln in key.read_text().splitlines() if ln and not ln.startswith("-----")]


@pytest.fixture
def d(tmp_path):
    s = tmp_path / "secrets"
    s.mkdir(mode=0o700)
    return s


# ---- tls module ----------------------------------------------------------------------------


@needs_openssl
def test_init_writes_pair_modes_and_sans(d):
    info = tls.init(
        d,
        ["appliance.lan", "appliance"],
        ["192.0.2.7", "2001:db8::5"],
        30,
        False,
        Recording(),
        NOW,
    )
    key, crt = d / tls.KEY_NAME, d / tls.CRT_NAME
    assert _mode(key) == 0o600
    assert _mode(crt) == 0o644
    text = _openssl_text(crt)
    assert "Subject: CN=appliance.lan" in text
    san = text.split("X509v3 Subject Alternative Name:")[1].splitlines()[1].strip()
    assert (
        san
        == "DNS:appliance.lan, DNS:appliance, IP Address:192.0.2.7, IP Address:2001:DB8:0:0:0:0:0:5"
    )
    assert info.dns == ("appliance.lan", "appliance")
    assert info.ips == ("192.0.2.7", "2001:db8::5")
    assert sorted(os.listdir(d)) == [tls.CRT_NAME, tls.KEY_NAME]  # no temp left


@needs_openssl
def test_init_runs_the_exact_openssl_argv(d):
    lr = Recording()
    tls.init(d, ["appliance.lan"], ["192.0.2.7"], 3650, False, lr, NOW)
    (call,) = lr.calls
    argv = call.argv
    assert argv[:16] == [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-days",
        "3650",
        "-subj",
        "/CN=appliance.lan",
        "-addext",
        "subjectAltName=DNS:appliance.lan,IP:192.0.2.7",
        "-keyout",
        argv[15],
    ]
    assert argv[16] == "-out" and len(argv) == 18
    for tmp in (argv[15], argv[17]):
        assert Path(tmp).parent == d
        assert Path(tmp).name.startswith(".board-tls-new-")


@needs_openssl
def test_fingerprint_matches_written_der(d):
    info = tls.init(d, ["appliance.lan"], ["192.0.2.7"], 30, False, Recording(), NOW)
    der = ssl.PEM_cert_to_DER_cert((d / tls.CRT_NAME).read_text())
    digest = hashlib.sha256(der).hexdigest().upper()
    expect = "SHA256:" + ":".join(digest[i : i + 2] for i in range(0, 64, 2))
    assert info.fingerprint == expect == tls.fingerprint(der)
    assert len(info.fingerprint) == len("SHA256:") + 32 * 3 - 1


def test_fingerprint_format():
    fp = tls.fingerprint(b"x")
    assert fp.startswith("SHA256:")
    pairs = fp.removeprefix("SHA256:").split(":")
    assert len(pairs) == 32
    assert all(len(p) == 2 and p == p.upper() for p in pairs)


@needs_openssl
def test_refuses_existing_pair(d):
    tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)
    before = {n: (d / n).read_bytes() for n in os.listdir(d)}
    lr = Recording()
    with pytest.raises(tls.CertProblem) as e:
        tls.init(d, ["other.lan"], [], 30, False, lr, NOW)
    assert e.value.reason == "already exists: use --replace"
    assert lr.calls == []  # refused before openssl
    assert {n: (d / n).read_bytes() for n in os.listdir(d)} == before


@needs_openssl
def test_refuses_when_only_one_of_the_pair_exists(d):
    (d / tls.CRT_NAME).write_text("x")
    with pytest.raises(tls.CertProblem, match="already exists: use --replace"):
        tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)


@needs_openssl
def test_replace_keeps_bak_0600(d):
    tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)
    old_key, old_crt = (d / tls.KEY_NAME).read_bytes(), (d / tls.CRT_NAME).read_bytes()
    tls.init(d, ["new.lan"], [], 30, True, Recording(), NOW)
    kb, cb = d / f"{tls.KEY_NAME}.bak.{STAMP}", d / f"{tls.CRT_NAME}.bak.{STAMP}"
    assert kb.read_bytes() == old_key and cb.read_bytes() == old_crt
    assert _mode(kb) == 0o600 and _mode(cb) == 0o600
    assert (d / tls.CRT_NAME).read_bytes() != old_crt
    assert _mode(d / tls.KEY_NAME) == 0o600 and _mode(d / tls.CRT_NAME) == 0o644
    assert tls.read_cert(d).dns == ("new.lan",)


@needs_openssl
def test_replace_never_overwrites_an_existing_bak(d):
    tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)
    tls.init(d, ["two.lan"], [], 30, True, Recording(), NOW)
    bak = (d / f"{tls.KEY_NAME}.bak.{STAMP}").read_bytes()
    with pytest.raises(tls.CertProblem):
        tls.init(d, ["three.lan"], [], 30, True, Recording(), NOW)  # same second
    assert (d / f"{tls.KEY_NAME}.bak.{STAMP}").read_bytes() == bak
    assert tls.read_cert(d).dns == ("two.lan",)
    assert not [n for n in os.listdir(d) if n.startswith(".board-tls-new-")]


def test_defaults_from_hostname_and_addresses():
    assert tls.default_names("appliance") == ["appliance", "appliance.local"]
    assert tls.default_names("appliance.lan") == ["appliance.lan"]
    lr = FakeLocalRunner([(_IP_ARGV, Result(0, _IP_ADDR, b""))])
    assert tls.default_ips(lr) == ["192.0.2.7"]
    lr.assert_done()


def test_default_ips_v6_global_only():
    v6 = json.dumps(
        [
            {"ifname": "lo", "addr_info": [{"family": "inet6", "local": "::1", "prefixlen": 128}]},
            {
                "ifname": "eth0",
                "addr_info": [
                    {"family": "inet6", "local": "2001:db8::1", "prefixlen": 64, "scope": "link"},
                    {
                        "family": "inet6",
                        "local": "2001:DB8:0::5",
                        "prefixlen": 64,
                        "scope": "global",
                    },
                    {
                        "family": "inet6",
                        "local": "2001:db8::9",
                        "prefixlen": 64,
                        "scope": "global",
                        "deprecated": True,
                    },
                    {
                        "family": "inet6",
                        "local": "2001:db8::a",
                        "prefixlen": 64,
                        "scope": "global",
                        "tentative": True,
                    },
                ],
            },
        ]
    ).encode()
    lr = FakeLocalRunner(
        [(_IP_ARGV, Result(0, _IP_ADDR, b"")), (["ip", "-j", "-6", "addr"], Result(0, v6, b""))]
    )
    assert tls.default_ips(lr, v6=True) == ["192.0.2.7", "2001:db8::5"]
    lr.assert_done()


def test_default_ips_v6_failure_is_cert_problem():
    lr = FakeLocalRunner(
        [(_IP_ARGV, Result(0, _IP_ADDR, b"")), (["ip", "-j", "-6", "addr"], Result(1, b"", b""))]
    )
    with pytest.raises(tls.CertProblem):
        tls.default_ips(lr, v6=True)


def test_default_ips_failure_is_cert_problem():
    lr = FakeLocalRunner([(_IP_ARGV, Result(1, b"", b"boom"))])
    with pytest.raises(tls.CertProblem):
        tls.default_ips(lr)


@pytest.mark.parametrize(
    "names, ips",
    [
        ([], ["192.0.2.7"]),
        (["bad/name"], []),
        (["a,DNS:evil"], []),
        (["-oops"], []),
        (["appliance.lan"], ["not-an-ip"]),
        (["appliance.lan"], ["192.0.2.7,IP:198.51.100.1"]),
    ],
)
def test_bad_names_or_ips_refused_before_openssl(d, names, ips):
    lr = FakeLocalRunner([])
    with pytest.raises(tls.CertProblem):
        tls.init(d, names, ips, 30, False, lr, NOW)
    assert lr.calls == []
    assert os.listdir(d) == []


def test_bad_days_refused(d):
    with pytest.raises(tls.CertProblem):
        tls.init(d, ["appliance.lan"], [], 0, False, FakeLocalRunner([]), NOW)


def test_openssl_missing_and_failing_fixed_reasons(d):
    lr = FakeLocalRunner([lambda c: (_ for _ in ()).throw(FileNotFoundError("openssl"))])
    with pytest.raises(tls.CertProblem) as e:
        tls.init(d, ["appliance.lan"], [], 30, False, lr, NOW)
    assert e.value.reason == "openssl not found"
    lr = FakeLocalRunner([lambda c: Result(127, b"", b"openssl: command not found")])
    with pytest.raises(tls.CertProblem) as e:
        tls.init(d, ["appliance.lan"], [], 30, False, lr, NOW)
    assert e.value.reason == "openssl not found"
    lr = FakeLocalRunner([lambda c: Result(1, b"", b"SENTINEL-STDERR")])
    with pytest.raises(tls.CertProblem) as e:
        tls.init(d, ["appliance.lan"], [], 30, False, lr, NOW)
    assert e.value.reason == "openssl failed (exit 1)"
    assert os.listdir(d) == []  # temps removed


def test_openssl_exit_0_without_output_is_failure(d):
    lr = FakeLocalRunner([lambda c: Result(0, b"", b"")])
    with pytest.raises(tls.CertProblem):
        tls.init(d, ["appliance.lan"], [], 30, False, lr, NOW)
    assert os.listdir(d) == []


def test_temps_are_0600_before_openssl_runs(d):
    seen = {}

    def check(c: LocalCall) -> Result:
        for p in (c.argv[c.argv.index("-keyout") + 1], c.argv[c.argv.index("-out") + 1]):
            seen[p] = _mode(Path(p))
        return Result(1, b"", b"")

    with pytest.raises(tls.CertProblem):
        tls.init(d, ["appliance.lan"], [], 30, False, FakeLocalRunner([check]), NOW)
    assert len(seen) == 2 and set(seen.values()) == {0o600}


@needs_openssl
def test_read_cert_ipv6_canonical_and_not_after(d):
    tls.init(d, ["Appliance.LAN"], ["2001:DB8::5"], 30, False, Recording(), NOW)
    info = tls.read_cert(d)
    assert info.ips == ("2001:db8::5",)
    assert info.not_after.endswith("GMT")
    assert isinstance(info, tls.CertInfo)


def test_read_cert_missing(d):
    with pytest.raises(tls.CertProblem):
        tls.read_cert(d)


def test_read_cert_garbled(d):
    (d / tls.CRT_NAME).write_text(
        "-----BEGIN CERTIFICATE-----\nnotbase64!!\n-----END CERTIFICATE-----\n"
    )
    with pytest.raises(tls.CertProblem):
        tls.read_cert(d)


@needs_openssl
def test_read_cert_without_san_refused(d, tmp_path):
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=x",
            "-keyout",
            str(tmp_path / "k"),
            "-out",
            str(d / tls.CRT_NAME),
        ],
        check=True,
        capture_output=True,
    )
    with pytest.raises(tls.CertProblem, match="subjectAltName"):
        tls.read_cert(d)


def test_read_cert_needs_test_decode_cert(d, monkeypatch):
    (d / tls.CRT_NAME).write_text("x")
    monkeypatch.delattr(ssl._ssl, "_test_decode_cert")
    with pytest.raises(tls.CertProblem) as e:
        tls.read_cert(d)
    assert e.value.reason == "cannot read the certificate on this Python"


# ---- CLI -----------------------------------------------------------------------------------


def _wire(monkeypatch, lr, hostname="appliance"):
    monkeypatch.setattr(_cli_board, "_make_localrunner", lambda: lr)
    monkeypatch.setattr(_cli_board, "_hostname", lambda: hostname)
    monkeypatch.setattr(_cli_board, "_now", lambda: NOW)


@needs_openssl
def test_cli_tls_init_defaults_and_show(d, monkeypatch, capsys):
    lr = Recording(ip_out=_IP_ADDR)
    _wire(monkeypatch, lr)
    assert cli.main(["board", "tls-init", "--secrets-dir", str(d)]) == 0
    out = capsys.readouterr().out.splitlines()
    info = tls.read_cert(d)
    assert out == [
        f"fingerprint {info.fingerprint}",
        "names: appliance, appliance.local",
        "addresses: 192.0.2.7",
    ]
    assert cli.main(["board", "tls-show", "--secrets-dir", str(d)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out == [
        f"fingerprint {info.fingerprint}",
        "names: appliance, appliance.local",
        "addresses: 192.0.2.7",
        f"expires {info.not_after}",
    ]


@needs_openssl
def test_cli_tls_init_given_names_ips_days(d, monkeypatch, capsys):
    lr = Recording()
    _wire(monkeypatch, lr)
    argv = ["board", "tls-init", "--secrets-dir", str(d), "--name", "a.lan", "--name", "b.lan"]
    argv += ["--ip", "192.0.2.9", "--days", "5"]
    assert cli.main(argv) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[1:] == ["names: a.lan, b.lan", "addresses: 192.0.2.9"]
    assert [c.argv[0] for c in lr.calls] == ["openssl"]  # no `ip` call when --ip is given
    assert lr.calls[0].argv[lr.calls[0].argv.index("-days") + 1] == "5"


@needs_openssl
def test_cli_refuses_existing_then_replace(d, monkeypatch, capsys):
    _wire(monkeypatch, Recording())
    base = ["board", "tls-init", "--secrets-dir", str(d), "--name", "a.lan"]
    assert cli.main(base) == 0
    capsys.readouterr()
    assert cli.main(base) == 2
    err = capsys.readouterr()
    assert err.err == "autohotfix: already exists: use --replace\n" and err.out == ""
    assert cli.main([*base, "--replace"]) == 0
    assert (d / f"{tls.KEY_NAME}.bak.{STAMP}").exists()


def test_openssl_missing_and_failing_exit_2_fixed_text(d, monkeypatch, capsys):
    base = ["board", "tls-init", "--secrets-dir", str(d), "--name", "a.lan", "--ip", "192.0.2.7"]
    _wire(monkeypatch, FakeLocalRunner([lambda c: (_ for _ in ()).throw(FileNotFoundError())]))
    assert cli.main(base) == 2
    cap = capsys.readouterr()
    assert cap.err == "autohotfix: openssl not found\n" and cap.out == ""
    _wire(monkeypatch, FakeLocalRunner([lambda c: Result(1, b"SENTINEL-OUT", b"SENTINEL-ERR")]))
    assert cli.main(base) == 2
    cap = capsys.readouterr()
    assert cap.err == "autohotfix: openssl failed (exit 1)\n" and cap.out == ""
    assert "SENTINEL" not in cap.err + cap.out
    assert os.listdir(d) == []


@needs_openssl
def test_no_key_bytes_in_output_or_argv(d, monkeypatch, capsys):
    lr = Recording()
    _wire(monkeypatch, lr)
    argv = ["board", "tls-init", "--secrets-dir", str(d), "--name", "a.lan", "--ip", "192.0.2.7"]
    assert cli.main(argv) == 0
    assert cli.main(["board", "tls-show", "--secrets-dir", str(d)]) == 0
    cap = capsys.readouterr()
    body = _key_body_lines(d / tls.KEY_NAME)
    assert body
    seen = cap.out + cap.err + "".join(repr(c) for c in lr.calls)
    for line in body:
        assert line not in seen
    for c in lr.calls:
        assert c.stdin == b""


@needs_openssl
def test_show_reads_real_file(d, monkeypatch, capsys):
    tls.init(d, ["a.lan"], ["192.0.2.7", "2001:db8::5"], 30, False, Recording(), NOW)
    info = tls.read_cert(d)
    assert cli.main(["board", "tls-show", "--secrets-dir", str(d)]) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"fingerprint {info.fingerprint}",
        "names: a.lan",
        "addresses: 192.0.2.7, 2001:db8::5",
        f"expires {info.not_after}",
    ]


def test_show_missing_or_garbled_exit_2(d, capsys):
    assert cli.main(["board", "tls-show", "--secrets-dir", str(d)]) == 2
    cap = capsys.readouterr()
    assert cap.err.startswith("autohotfix: ") and cap.out == ""
    (d / tls.CRT_NAME).write_text("garbage\n")
    assert cli.main(["board", "tls-show", "--secrets-dir", str(d)]) == 2
    cap = capsys.readouterr()
    assert cap.err.startswith("autohotfix: ") and cap.out == ""
    assert "garbage" not in cap.err


# ---- r9 I1: root reads the certificate bounded, never through a FIFO, device or link


def _bounded(fn, limit=5.0):
    import threading

    box: dict = {}

    def go():
        try:
            box["v"] = fn()
        except BaseException as e:  # noqa: BLE001 - handed back to the test
            box["e"] = e

    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(limit)
    assert not t.is_alive(), f"still blocked after {limit} s"
    if "e" in box:
        raise box["e"]
    return box["v"]


@pytest.mark.parametrize("strict", [False, True])
def test_read_cert_refuses_fifo_device_dir_and_oversize_without_hanging(d, strict):
    crt = d / tls.CRT_NAME
    os.mkfifo(crt)
    with pytest.raises(tls.CertProblem, match="cannot read"):
        _bounded(lambda: tls.read_cert(d, strict=strict))
    crt.unlink()
    os.symlink("/dev/zero", crt)
    with pytest.raises(tls.CertProblem, match="cannot read"):
        _bounded(lambda: tls.read_cert(d, strict=strict))
    crt.unlink()
    crt.mkdir()
    with pytest.raises(tls.CertProblem, match="cannot read"):
        tls.read_cert(d, strict=strict)
    crt.rmdir()
    crt.write_bytes(b"A" * (tls.CRT_MAX_BYTES + 1))
    with pytest.raises(tls.CertProblem, match="cannot read"):
        tls.read_cert(d, strict=strict)


def test_strict_read_cert_never_follows_a_link(d, tmp_path):
    info = tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)
    other = tmp_path / "elsewhere"
    other.mkdir()
    shutil.move(d / tls.CRT_NAME, other / tls.CRT_NAME)
    os.symlink(other / tls.CRT_NAME, d / tls.CRT_NAME)
    assert tls.read_cert(d).fingerprint == info.fingerprint  # the board's own reader: unchanged
    with pytest.raises(tls.CertProblem, match="cannot read"):
        tls.read_cert(d, strict=True)


# ---- p26 review M4: root's strict read decodes in a private directory, never the shared /tmp


def test_strict_decode_uses_the_private_dir_never_tempdir(d, tmp_path, monkeypatch):
    info = tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)
    priv = tmp_path / "run" / "tls-decode"
    priv.parent.mkdir()
    monkeypatch.setattr(tls, "PRIVATE_DECODE_DIR", priv)
    seen: list = []
    real = tls.tempfile.mkstemp
    monkeypatch.setattr(
        tls.tempfile, "mkstemp", lambda **kw: (seen.append(kw.get("dir")), real(**kw))[1]
    )
    assert tls.read_cert(d, strict=True).fingerprint == info.fingerprint
    assert seen == [priv] and stat.S_IMODE(os.stat(priv).st_mode) == 0o700
    assert list(priv.iterdir()) == []  # the temp is removed
    seen.clear()
    tls.read_cert(d)  # the board's own read: unchanged
    assert seen == [None]


def test_strict_decode_refuses_a_link_or_shared_private_dir(d, tmp_path, monkeypatch):
    tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    link = tmp_path / "tls-decode"
    os.symlink(elsewhere, link)
    monkeypatch.setattr(tls, "PRIVATE_DECODE_DIR", link)
    with pytest.raises(tls.CertProblem, match="cannot read"):
        tls.read_cert(d, strict=True)
    assert list(elsewhere.iterdir()) == []
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o1777)
    monkeypatch.setattr(tls, "PRIVATE_DECODE_DIR", shared)
    with pytest.raises(tls.CertProblem, match="cannot read"):
        tls.read_cert(d, strict=True)
    assert list(shared.iterdir()) == []


def test_a_full_tmp_does_not_break_the_strict_read(d, tmp_path, monkeypatch):
    info = tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)
    monkeypatch.setattr(tls.tempfile, "tempdir", str(tmp_path / "no-such-tmp"))
    assert tls.read_cert(d, strict=True).fingerprint == info.fingerprint


# ---- p26 review round 2 m1: root's init verifies its new certificate in the private dir


def _no_tempdir(monkeypatch, tmp_path):
    monkeypatch.setattr(tls.tempfile, "tempdir", str(tmp_path / "no-such-tmp"))


def test_private_decode_init_works_with_an_unusable_tempdir(d, tmp_path, monkeypatch):
    """readdress (root) passes private_decode=True: the verify of the new certificate decodes in
    PRIVATE_DECODE_DIR, so a full or hostile shared /tmp cannot stop a re-issue."""
    _no_tempdir(monkeypatch, tmp_path)
    info = tls.init(d, ["appliance.lan"], ["192.0.2.7"], 30, False, Recording(), NOW,
                    private_decode=True)  # fmt: skip
    assert info.dns == ("appliance.lan",) and info.ips == ("192.0.2.7",)
    assert list(tls.PRIVATE_DECODE_DIR.iterdir()) == []


def test_off_appliance_init_still_uses_the_shared_tempdir(d, monkeypatch):
    """`board tls-init` (the board user, off the appliance) is unchanged: no private dir."""
    seen: list = []
    real = tls.tempfile.mkstemp
    monkeypatch.setattr(
        tls.tempfile, "mkstemp", lambda **kw: (seen.append(kw.get("dir")), real(**kw))[1]
    )
    tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)
    assert seen == [None] and not tls.PRIVATE_DECODE_DIR.exists()


def test_a_verify_that_cannot_decode_says_so_not_openssl_failed(d, tmp_path, monkeypatch):
    _no_tempdir(monkeypatch, tmp_path)
    with pytest.raises(tls.CertProblem) as e:
        tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)
    assert e.value.reason.startswith("cannot verify the new certificate")
    assert "openssl failed" not in e.value.reason
    assert sorted(p.name for p in d.iterdir()) == []  # temps removed, nothing installed


# ---- r1 minors (p27 G5 G) --------------------------------------------------------------------


@needs_openssl
def test_a_first_name_over_64_characters_gets_a_fixed_cn(d):
    """The X.509 CN holds at most 64 characters: a longer first name puts a fixed CN in the
    subject; the SAN carries every name (r1 minor: was a bare 'openssl failed (exit 1)')."""
    long = "a" * 60 + ".example.lan"
    assert len(long) > 64
    info = tls.init(d, [long, "short.lan"], ["192.0.2.7"], 30, False, Recording(), NOW)
    assert info.dns == (long, "short.lan")
    text = _openssl_text(d / tls.CRT_NAME)
    assert f"Subject: CN={tls.FIXED_CN}" in text and f"DNS:{long}" in text
    n64 = "b" * 31 + "." + "c" * 32
    tls.init(d, [n64], [], 30, True, Recording(), NOW.replace(second=59))
    assert f"Subject: CN={n64}" in _openssl_text(d / tls.CRT_NAME)  # 64 fits as it is


@needs_openssl
@pytest.mark.parametrize("fail_on", ["key", "crt"])
def test_replace_rename_failure_puts_the_old_pair_back(d, monkeypatch, fail_on):
    """r1 minor: a rename of the new pair failing after the old one moved to `.bak` renames the
    backups back before the error, so the live pair is the old one and nothing is half made."""
    tls.init(d, ["appliance.lan"], [], 30, False, Recording(), NOW)
    os.chmod(d / tls.CRT_NAME, 0o640)  # as readdress._settle_pair leaves it (fix round 1, PoC)
    modes = {n: stat.S_IMODE(os.stat(d / n).st_mode) for n in (tls.KEY_NAME, tls.CRT_NAME)}
    old = {n: (d / n).read_bytes() for n in (tls.KEY_NAME, tls.CRT_NAME)}
    target = d / (tls.KEY_NAME if fail_on == "key" else tls.CRT_NAME)
    real = os.rename

    def rename(src, dst, *a, **k):
        if Path(dst) == target and Path(src).name.startswith(tls.TMP_PREFIX):
            raise OSError(5, "Input/output error")
        return real(src, dst, *a, **k)

    monkeypatch.setattr(tls.os, "rename", rename)
    with pytest.raises(tls.CertProblem, match="cannot write the certificate files"):
        tls.init(d, ["new.lan"], [], 30, True, Recording(), NOW.replace(second=59))
    monkeypatch.setattr(tls.os, "rename", real)
    assert {n: (d / n).read_bytes() for n in old} == old
    assert sorted(os.listdir(d)) == [tls.CRT_NAME, tls.KEY_NAME]  # no .bak, no temp left
    assert tls.read_cert(d).dns == ("appliance.lan",)
    # G5 fix round 1: the restored pair keeps its own modes (the cert was put back 0600)
    assert {n: stat.S_IMODE(os.stat(d / n).st_mode) for n in old} == modes
