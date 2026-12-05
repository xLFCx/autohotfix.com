# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`board nginx-conf` and `board/nginx_conf.py` (decision 0077 r2)."""

from __future__ import annotations

import os
import re
import shutil
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from autohotfix import __version__, cli
from autohotfix.board import nginx_conf, serve, tls
from autohotfix.localrun import SubprocessRunner

FIXTURE = Path(__file__).parent / "fixtures" / "nginx_conf_golden.conf"
NOW = datetime(2026, 12, 2, 3, 4, 5, tzinfo=UTC)
SOCK = "/run/autohotfix/front.sock"

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl absent")
_FP = re.compile(
    r"^# certificate fingerprint: SHA256:(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$", re.MULTILINE
)


@pytest.fixture
def d(tmp_path):
    s = tmp_path / "secrets"
    s.mkdir(mode=0o700)
    if shutil.which("openssl") is not None:
        tls.init(s, ["appliance.lan"], ["192.0.2.7"], 30, False, SubprocessRunner(), NOW)
    return s


def _normalised(text: str, secrets_dir: Path) -> str:
    assert len(_FP.findall(text)) == 1
    text = _FP.sub("# certificate fingerprint: <FINGERPRINT>", text)
    text = text.replace(f"autohotfix {__version__}, free", "autohotfix <VERSION>, free")
    return text.replace(str(secrets_dir), "/srv/secrets")


@needs_openssl
def test_golden(d):
    out = nginx_conf.render(d, Path(SOCK))
    assert _normalised(out, d) == FIXTURE.read_text()
    assert tls.read_cert(d).fingerprint in out


@needs_openssl
def test_non_443_redirect_carries_port(d):
    out = nginx_conf.render(d, Path(SOCK), https_port=8443, http_port=8080)
    assert "return 301 https://$host:8443$request_uri;" in out
    assert "listen 8443 ssl default_server;" in out
    assert "listen [::]:8443 ssl default_server;" in out
    assert "listen 8080;" in out and "listen [::]:8080;" in out
    assert "return 301 https://$host$request_uri;" not in out


@needs_openssl
def test_no_hsts(d):
    out = nginx_conf.render(d, Path(SOCK))
    assert "strict-transport-security" not in out.lower()
    # nginx adds headers only to its own limit page (the board sets them everywhere else)
    blocks = _blocks(out)
    assert out.count("add_header") == blocks["@limited"].count("add_header")


@needs_openssl
def test_limit_page_is_the_board_page_with_the_board_headers(d):
    """The limit's 429 is the branded page (html.limited_page), served by nginx itself with the
    board's own headers; the board's 429s are not intercepted."""
    from autohotfix.board import html
    from autohotfix.board.app import HEADERS

    out = nginx_conf.render(d, Path(SOCK))
    assert "    error_page 429 @limited;" in out
    assert "proxy_intercept_errors" not in out
    body = _blocks(out)["@limited"]
    assert f"return 429 '{html.limited_page()}';" in body
    assert html.LIMITED_TITLE in body and "/static/board.css" in body
    for k, v in HEADERS:
        assert f'add_header {k} "{v}" always;' in body
    assert "proxy_pass" not in body


def test_limit_page_refuses_text_nginx_would_read(monkeypatch):
    """A quote, backslash, newline or `$` (an nginx variable) in the page is refused, never written."""
    from autohotfix.board import html

    for bad in ("'", "\\", "$host", "\n"):
        monkeypatch.setattr(html, "limited_page", lambda b=bad: f"<p>{b}</p>")
        with pytest.raises(nginx_conf.CertProblem):
            nginx_conf._limited_location()


@needs_openssl
def test_out_atomic_0644(d, tmp_path, capsys):
    out = tmp_path / "board.conf"
    out.write_text("old")
    os.chmod(out, 0o600)
    old_umask = os.umask(0o077)
    try:
        argv = ["board", "nginx-conf", "--secrets-dir", str(d), "--socket", SOCK]
        assert cli.main([*argv, "--out", str(out)]) == 0
    finally:
        os.umask(old_umask)
    assert capsys.readouterr().out == ""
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o644
    assert out.read_text() == nginx_conf.render(d, Path(SOCK))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["board.conf", "secrets"]
    assert cli.main(argv) == 0  # no --out: printed
    assert capsys.readouterr().out == out.read_text()


def test_missing_cert_exit_2(tmp_path, capsys):
    s = tmp_path / "s"
    s.mkdir()
    argv = ["board", "nginx-conf", "--secrets-dir", str(s), "--socket", SOCK]
    assert cli.main(argv) == 2
    cap = capsys.readouterr()
    assert cap.out == ""
    assert cap.err == "autohotfix: no board-tls.crt: run `autohotfix board tls-init`\n"


@needs_openssl
def test_missing_key_exit_2(d, capsys):
    (d / tls.KEY_NAME).unlink()
    argv = ["board", "nginx-conf", "--secrets-dir", str(d), "--socket", SOCK]
    assert cli.main(argv) == 2
    assert "board-tls.key" in capsys.readouterr().err


@needs_openssl
@pytest.mark.parametrize(
    "sock",
    [
        "front.sock",
        "run/front.sock",
        "/run/a b/front.sock",
        "/run/a\tb.sock",
        "/run/a;b.sock",
        "/run/a{b.sock",
        "/run/a}b.sock",
        '/run/a"b.sock',
        "/run/a'b.sock",
        "/run/a$b.sock",
        "/run/a#b.sock",
        "/run/a\\b.sock",
        "/run/a`b.sock",
        "/run/a:b/s.sock",
        "/run/a?b.sock",
        "/run/a%b.sock",
    ],
)
def test_socket_path_must_be_absolute(d, sock, capsys):
    argv = ["board", "nginx-conf", "--secrets-dir", str(d), "--socket", sock]
    assert cli.main(argv) == 2
    cap = capsys.readouterr()
    assert cap.out == "" and cap.err.startswith("autohotfix: --socket must")
    assert cap.err.count("\n") == 1 and sock not in cap.err


@pytest.mark.parametrize("ch", [" ", ";", "{", "}", '"', "'", "$", "#", "\\", "`"])
def test_secrets_dir_special_chars_exit_2(tmp_path, ch, capsys):
    s = tmp_path / f"se{ch}crets"
    argv = ["board", "nginx-conf", "--secrets-dir", str(s), "--socket", SOCK]
    assert cli.main(argv) == 2
    cap = capsys.readouterr()
    assert cap.out == "" and cap.err.startswith("autohotfix: --secrets-dir must not contain")
    assert cap.err.count("\n") == 1 and str(s) not in cap.err


def test_colon_socket_refused_by_render_and_serve(tmp_path):
    """m8: nginx ends `unix:<path>:` at the first ':', so `/run/a:b/s.sock` would proxy to
    `/run/a`. `render` and `check_front_path` share one predicate and both refuse it."""
    with pytest.raises(tls.CertProblem) as e:
        nginx_conf.render(tmp_path, Path("/run/a:b/s.sock"))
    assert str(e.value) == f"--socket {serve.SOCKET_PATH_CHARS_TEXT}"
    d = tmp_path / "a:b"
    d.mkdir(mode=0o700)
    with pytest.raises(ValueError) as e:
        serve.check_front_path(d / "s.sock")
    assert str(e.value) == f"the front socket path {serve.SOCKET_PATH_CHARS_TEXT}"


def test_socket_predicate_covers_every_config_unsafe_char():
    for ch in " \t\n;{}\"'`\\$#:?%\x00\x7f":
        assert not serve.socket_path_ok(f"/run/a{ch}b.sock"), repr(ch)
        assert not serve.socket_path_ok(f"/run/a{ch}b/front.sock"), repr(ch)
    assert serve.socket_path_ok(SOCK)
    assert serve.socket_path_ok("/run/autohotfix-1_2.x/front.sock")


@needs_openssl
def test_bad_ports_exit_2(d, capsys):
    base = ["board", "nginx-conf", "--secrets-dir", str(d), "--socket", SOCK]
    assert cli.main([*base, "--https-port", "0"]) == 2
    assert cli.main([*base, "--http-port", "70000"]) == 2
    assert cli.main([*base, "--https-port", "80"]) == 2
    capsys.readouterr()


def test_strict_render_reads_the_certificate_like_root(tmp_path, monkeypatch):
    """p26 review round 2: readdress renders with strict=True (no link, private decode dir);
    `board nginx-conf` keeps the default."""
    from autohotfix.board import nginx_conf as nc
    from autohotfix.board import tls as t

    seen: list = []
    monkeypatch.setattr(
        nc,
        "read_cert",
        lambda d, **kw: (seen.append(kw), (_ for _ in ()).throw(t.CertProblem("x"))),
    )
    for kw in ({}, {"strict": True}):
        with pytest.raises(t.CertProblem):
            nc.render(tmp_path, tmp_path / "s.sock", **kw)
    assert seen == [{"strict": False}, {"strict": True}]


# ---- the client address and limit_req (launch review r1 / r9 I2, 0077 r2 amended 2026-12-05) ----


def _blocks(out: str) -> dict[str, str]:
    """Each `location <match> { ... }` body of the HTTPS server, keyed by its match."""
    return {
        m.group(1): m.group(2)
        for m in re.finditer(r"location ([^{]+?) \{(.*?)\n    \}", out, re.DOTALL)
    }


@needs_openssl
def test_every_proxied_location_overwrites_the_client_header(d):
    """The board reads the client from X-Real-IP on the front only; nginx sets it from the TCP
    peer in EVERY location that proxies, so a client-sent value never reaches the board."""
    from autohotfix.board import _client

    out = nginx_conf.render(d, Path(SOCK))
    blocks = _blocks(out)
    assert set(blocks) == {"/", "= /login", "= /claim", "@limited"}
    assert "proxy_pass" not in blocks.pop("@limited")  # nginx's own page: nothing proxied
    for match, body in blocks.items():
        assert f"proxy_set_header {_client.HEADER} $remote_addr;" in body, match
        assert "proxy_pass http://unix:/run/autohotfix/front.sock:;" in body, match
        assert 'proxy_set_header X-Forwarded-For "";' in body, match
    assert out.count("proxy_pass ") == out.count(f"proxy_set_header {_client.HEADER} $remote_addr;")
    assert "underscores_in_headers off;" in out and "ignore_invalid_headers on;" in out
    assert _client.ENVIRON_KEY == "HTTP_" + _client.HEADER.upper().replace("-", "_")


@needs_openssl
def test_limit_req_on_login_and_claim_posts_only(d):
    out = nginx_conf.render(d, Path(SOCK))
    head = out.split("server {", 1)[0]  # http context: before any server block
    assert "map $request_method $autohotfix_auth_key {" in head
    assert "POST $binary_remote_addr;" in head and 'default "";' in head
    assert "limit_req_zone $autohotfix_auth_key zone=autohotfix_auth:1m rate=10r/m;" in head
    blocks = _blocks(out)
    for match in ("= /login", "= /claim"):
        assert "limit_req zone=autohotfix_auth burst=5 nodelay;" in blocks[match], match
        assert "limit_req_status 429;" in blocks[match], match
    assert "limit_req " not in blocks["/"]
