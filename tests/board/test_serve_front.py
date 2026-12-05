# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`board serve --front-socket`: the unix socket nginx reaches the board through, and the marker
only its handler sets (decision 0077 r3, r5, r7)."""

from __future__ import annotations

import grp
import http.client
import os
import shutil
import socket
import stat
import threading
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from wsgiref.simple_server import WSGIRequestHandler

import pytest

from autohotfix import _cli_board, cli
from autohotfix.board import app as board_app
from autohotfix.board import serve, tls
from autohotfix.localrun import SubprocessRunner

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl absent")
NOW = datetime(2026, 12, 2, 3, 4, 5, tzinfo=UTC)


def _echo(environ, start_response):
    marker = environ.get(serve.FRONT_KEY, "absent")
    body = f"{marker!r} [{environ.get('REMOTE_ADDR')}] [{environ.get('REMOTE_HOST')}]".encode()
    start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", str(len(body)))])
    return [body]


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: Path) -> None:
        super().__init__("appliance.lan")
        self._path = str(path)

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(self._path)
        self.sock = s


def _get(conn, headers=None) -> tuple[int, bytes]:
    conn.request("GET", "/x?q=sentinel-query", headers=headers or {})
    r = conn.getresponse()
    out = r.status, r.read()
    conn.close()
    return out


class Running:
    def __init__(self, server):
        self.server = server
        self.thread = threading.Thread(target=server.serve_forever)

    def __enter__(self):
        self.thread.start()
        return self.server

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
        assert not self.thread.is_alive()


@pytest.fixture
def sockdir(tmp_path):
    d = tmp_path / "run"
    d.mkdir(mode=0o750)
    return d


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def test_front_requests_carry_marker(sockdir, capsys):
    """0077 r3: the socket handler marks its requests; the loopback handler never does, even
    when a client sends a header of that name; no client address reaches the app or the log."""
    path = sockdir / "board.sock"
    with Running(serve.make_front_server(path, _echo)):
        status, body = _get(UnixHTTPConnection(path), {"autohotfix.front": "x"})
    assert (status, body) == (200, b"True [] []")
    with Running(serve.make_server("127.0.0.1", 0, _echo)) as lo:
        c = http.client.HTTPConnection("127.0.0.1", lo.server_port)
        status, body = _get(c, {"autohotfix.front": "True"})
    assert status == 200 and body.startswith(b"'absent' [127.0.0.1]")
    err = capsys.readouterr().err
    assert err.count("board: GET /x 200\n") == 2
    assert "sentinel-query" not in err and "appliance.lan" not in err


def test_loopback_handler_drops_marker(monkeypatch):
    """0077 r3 (defence in depth): a marker in the loopback environ, however it got there, goes."""
    real = WSGIRequestHandler.get_environ

    def planted(self):
        env = real(self)
        env[serve.FRONT_KEY] = True
        return env

    monkeypatch.setattr(WSGIRequestHandler, "get_environ", planted)
    with Running(serve.make_server("127.0.0.1", 0, _echo)) as lo:
        status, body = _get(http.client.HTTPConnection("127.0.0.1", lo.server_port))
    assert status == 200 and body.startswith(b"'absent'")


def test_socket_mode_0660(sockdir):
    path = sockdir / "board.sock"
    server = serve.make_front_server(path, _echo)
    try:
        assert stat.S_ISSOCK(os.lstat(path).st_mode)
        assert _mode(path) == 0o660
    finally:
        server.server_close()


def _other_gid() -> int | None:
    """A group the test may give a file that is not its effective group, or None."""
    mine = os.getegid()
    if os.geteuid() == 0:
        gids = [g.gr_gid for g in grp.getgrall()]
    else:
        gids = os.getgroups()
    return next((g for g in gids if g != mine), None)


def test_socket_takes_directory_group(sockdir):
    """0077 r3: the socket's group is its directory's group (setgid inherits it; the image makes
    the directory setgid to nginx's group)."""
    gid = _other_gid()
    if gid is not None:
        os.chown(sockdir, -1, gid)
    os.chmod(sockdir, 0o2750)
    path = sockdir / "board.sock"
    server = serve.make_front_server(path, _echo)
    try:
        assert os.lstat(path).st_gid == os.stat(sockdir).st_gid
    finally:
        server.server_close()
    if gid is None:
        pytest.skip("no second usable group: only the same-group case was checked")


def test_socket_chowned_to_directory_group_without_setgid(sockdir):
    """Without setgid the socket starts in the process's group; the board moves it."""
    gid = _other_gid()
    if gid is None:
        pytest.skip("no second usable group")
    os.chown(sockdir, -1, gid)
    os.chmod(sockdir, 0o750)
    path = sockdir / "board.sock"
    server = serve.make_front_server(path, _echo)
    try:
        assert os.lstat(path).st_gid == gid and _mode(path) == 0o660
    finally:
        server.server_close()


def test_group_failure_closes_and_unlinks(sockdir, monkeypatch):
    gid = _other_gid()
    if gid is None:
        pytest.skip("no second usable group")
    os.chown(sockdir, -1, gid)
    os.chmod(sockdir, 0o750)

    def refuse(*a, **k):
        raise PermissionError(1, "not permitted")

    monkeypatch.setattr(os, "chown", refuse)
    path = sockdir / "board.sock"
    with pytest.raises(ValueError) as e:
        serve.make_front_server(path, _echo)
    assert str(e.value) == "cannot give the front socket to its directory's group"
    assert not os.path.lexists(path)


def test_group_set_before_mode(sockdir, monkeypatch):
    """m12: the socket gets its directory's group before it is made 0660; on a group failure
    the mode is never widened."""
    gid = _other_gid()
    if gid is None:
        pytest.skip("no second usable group")
    os.chown(sockdir, -1, gid)
    os.chmod(sockdir, 0o750)
    path = sockdir / "board.sock"
    calls: list[str] = []
    real_chown, real_chmod = os.chown, os.chmod
    monkeypatch.setattr(os, "chown", lambda *a, **k: calls.append("chown") or real_chown(*a, **k))
    monkeypatch.setattr(os, "chmod", lambda *a, **k: calls.append("chmod") or real_chmod(*a, **k))
    server = serve.make_front_server(path, _echo)
    try:
        assert calls == ["chown", "chmod"]
        assert os.lstat(path).st_gid == gid and _mode(path) == 0o660
    finally:
        server.server_close()

    def refuse(*a, **k):
        raise PermissionError(1, "not permitted")

    calls.clear()
    monkeypatch.setattr(os, "chown", refuse)
    other = sockdir / "other.sock"
    with pytest.raises(ValueError):
        serve.make_front_server(other, _echo)
    assert calls == [] and not os.path.lexists(other)


def _stale_socket(path: Path) -> None:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(path))
    s.close()  # the file stays; nobody listens: what a crash leaves


def test_stale_socket_replaced_regular_file_refused(sockdir):
    """Review Focus 1: a socket left by a crash is removed and the board starts; a regular file
    at the path is refused and kept."""
    path = sockdir / "board.sock"
    _stale_socket(path)
    with Running(serve.make_front_server(path, _echo)):
        assert _get(UnixHTTPConnection(path))[0] == 200
    other = sockdir / "notes"
    other.write_bytes(b"keep me")
    with pytest.raises(ValueError) as e:
        serve.check_front_path(other)
    assert str(e.value) == "the front socket path exists and is not a socket"
    with pytest.raises(ValueError):
        serve.make_front_server(other, _echo)
    assert other.read_bytes() == b"keep me"


def test_symlink_at_path_refused(sockdir):
    path = sockdir / "board.sock"
    _stale_socket(sockdir / "real.sock")
    path.symlink_to(sockdir / "real.sock")
    with pytest.raises(ValueError) as e:
        serve.check_front_path(path)
    assert str(e.value) == "the front socket path exists and is not a socket"


def test_live_socket_refused(sockdir):
    """A socket another process still listens on is not stale: it is never taken over."""
    path = sockdir / "board.sock"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(path))
    s.listen(1)
    try:
        with pytest.raises(ValueError) as e:
            serve.make_front_server(path, _echo)
        assert str(e.value) == "another process is serving on the front socket"
        assert stat.S_ISSOCK(os.lstat(path).st_mode)
    finally:
        s.close()


@pytest.mark.parametrize("mode", [0o777, 0o1777, 0o757])
def test_world_writable_dir_refused(sockdir, mode):
    os.chmod(sockdir, mode)
    with pytest.raises(ValueError) as e:
        serve.check_front_path(sockdir / "board.sock")
    assert str(e.value) == "the front socket's directory must not be world-writable"


def test_relative_path_refused():
    with pytest.raises(ValueError) as e:
        serve.check_front_path(Path("run/board.sock"))
    assert str(e.value) == "the front socket path must be absolute"


def test_missing_dir_and_long_path_refused(tmp_path):
    with pytest.raises(ValueError) as e:
        serve.check_front_path(tmp_path / "nope" / "board.sock")
    assert str(e.value) == "the front socket's directory does not exist"
    with pytest.raises(ValueError) as e:
        serve.check_front_path(tmp_path / ("x" * 120))
    assert str(e.value) == "the front socket path is too long"


@pytest.mark.parametrize("name", ["a:b", "a?b", "a%b", "a$b", "a#b", "a b", "a;b"])
def test_special_char_path_refused(tmp_path, name):
    """m8: nginx ends `unix:<path>:` at the first ':' (`/run/a:b/s.sock` proxies to `/run/a`);
    the same predicate as `board nginx-conf` refuses it, before anything binds."""
    d = tmp_path / name
    d.mkdir(mode=0o700)
    for path in (d / "board.sock", tmp_path / f"{name}.sock"):
        with pytest.raises(ValueError) as e:
            serve.check_front_path(path)
        assert str(e.value) == f"the front socket path {serve.SOCKET_PATH_CHARS_TEXT}"
        with pytest.raises(ValueError):
            serve.make_front_server(path, _echo)
        assert not os.path.lexists(path)


def test_serve_refuses_colon_path_before_bind(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(tls, "read_cert", lambda d: tls.CertInfo("f", ("a.lan",), (), "x"))
    monkeypatch.setattr(serve, "make_server", lambda *a, **k: pytest.fail("bound loopback"))
    d = tmp_path / "a:b"
    d.mkdir(mode=0o700)
    assert cli.main(_argv(tmp_path, d / "s.sock")) == 2
    err = capsys.readouterr().err
    assert err == f"autohotfix: the front socket path {serve.SOCKET_PATH_CHARS_TEXT}\n"
    assert list(d.iterdir()) == []


# ---- `board serve --front-socket` -------------------------------------------------------------


def _argv(tmp_path, sock, *extra):
    d = str(tmp_path / "secrets")
    return [
        "board", "serve", "--config-dir", d, "--state", d, "--secrets-dir", d,
        "--front-socket", str(sock), *extra,
    ]  # fmt: skip


def test_serve_refuses_missing_cert_before_bind(tmp_path, sockdir, monkeypatch, capsys):
    """0077 r3: no certificate is exit 2 with tls' fixed reason, before any socket is made."""
    (tmp_path / "secrets").mkdir(mode=0o700)
    monkeypatch.setattr(serve, "make_server", lambda *a, **k: pytest.fail("bound loopback"))
    monkeypatch.setattr(serve, "make_front_server", lambda *a, **k: pytest.fail("bound front"))
    sock = sockdir / "board.sock"
    assert cli.main(_argv(tmp_path, sock)) == 2
    err = capsys.readouterr().err
    assert err == "autohotfix: no board-tls.crt: run `autohotfix board tls-init`\n"
    assert list(sockdir.iterdir()) == []


def test_serve_refuses_bad_path_before_bind(tmp_path, sockdir, monkeypatch, capsys):
    monkeypatch.setattr(tls, "read_cert", lambda d: tls.CertInfo("f", ("a.lan",), (), "x"))
    monkeypatch.setattr(serve, "make_server", lambda *a, **k: pytest.fail("bound loopback"))
    (sockdir / "board.sock").write_bytes(b"")
    assert cli.main(_argv(tmp_path, sockdir / "board.sock")) == 2
    err = capsys.readouterr().err
    assert err == "autohotfix: the front socket path exists and is not a socket\n"


def _ns(**kw):
    base = {"keys_dir": None, "known_hosts": None, "import_without_tls": False}
    return SimpleNamespace(**{**base, "front_socket": None, **kw})


def test_importer_with_front_without_tunnel_flag(tmp_path):
    """Ruling 3 / 0077 r5: keys + known_hosts + the front enables the import for the front only;
    the tunnel's partial-flag texts are unchanged."""
    k, kh, s = tmp_path / "k", tmp_path / "kh", tmp_path / "s"
    cfg = _cli_board._importer(_ns(keys_dir=k, known_hosts=kh, front_socket=s))
    assert (cfg.keys_dir, cfg.known_hosts, cfg.tunnel_ok) == (k, kh, False)
    cfg = _cli_board._importer(
        _ns(keys_dir=k, known_hosts=kh, front_socket=s, import_without_tls=True)
    )
    assert cfg.tunnel_ok is True
    cfg = _cli_board._importer(_ns(keys_dir=k, known_hosts=kh, import_without_tls=True))
    assert cfg.tunnel_ok is True
    assert _cli_board._importer(_ns(front_socket=s)) is None
    for partial in (
        _ns(keys_dir=k, front_socket=s),
        _ns(known_hosts=kh, front_socket=s),
        _ns(import_without_tls=True, front_socket=s),
        _ns(keys_dir=k, known_hosts=kh),
    ):
        with pytest.raises(ValueError) as e:
            _cli_board._importer(partial)
        assert str(e.value) == _cli_board._IMPORT_FLAGS


class _Loopback:
    """A loopback server stand-in whose serve_forever runs `during` and then gets Ctrl-C."""

    server_port = 1

    def __init__(self, during):
        self.during = during
        self.closed = False

    def serve_forever(self):
        self.during()
        raise KeyboardInterrupt

    def server_close(self):
        self.closed = True


@needs_openssl
def test_shutdown_removes_socket(tmp_path, sockdir, monkeypatch, capsys):
    """0077 r3 r7: the front serves the same app in a thread with the certificate's names, logs
    a count only, and on shutdown both servers close and the socket file goes."""
    secrets = tmp_path / "secrets"
    secrets.mkdir(mode=0o700)
    tls.init(secrets, ["appliance.lan"], ["192.0.2.7"], 30, False, SubprocessRunner(), NOW)
    sock = sockdir / "board.sock"
    seen, loops, results = [], [], []
    real_ctx = board_app.BoardCtx
    monkeypatch.setattr(
        board_app, "BoardCtx", lambda *a, **k: seen.append(real_ctx(*a, **k)) or seen[-1]
    )

    def during():
        results.append(_get(UnixHTTPConnection(sock), {"Host": "appliance.lan"})[0])

    def fake_make(host, port, wsgi):
        loops.append(_Loopback(during))
        return loops[-1]

    monkeypatch.setattr(serve, "make_server", fake_make)
    assert cli.main(_argv(tmp_path, sock)) == 0
    assert len(results) == 1  # the board app answered over the socket (its Host rules: r4)
    assert seen[-1].front_names() == ("appliance.lan", "192.0.2.7")
    assert seen[-1].importer is None
    assert loops[-1].closed
    assert not os.path.lexists(sock)
    err = capsys.readouterr().err
    assert "board: front socket ready (2 names)\n" in err
    for bad in ("appliance.lan", "192.0.2.7", "SHA256", str(sock)):
        assert bad not in err
    assert not [t for t in threading.enumerate() if t.name.startswith("board-front")]


@needs_openssl
def test_serve_front_bind_failure_closes_loopback(tmp_path, sockdir, monkeypatch, capsys):
    secrets = tmp_path / "secrets"
    secrets.mkdir(mode=0o700)
    tls.init(secrets, ["appliance.lan"], [], 30, False, SubprocessRunner(), NOW)
    loops = []
    monkeypatch.setattr(
        serve, "make_server", lambda h, p, w: loops.append(_Loopback(lambda: None)) or loops[-1]
    )

    def boom(*a, **k):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(serve, "make_front_server", boom)
    assert cli.main(_argv(tmp_path, sockdir / "board.sock")) == 2
    assert capsys.readouterr().err.endswith(
        "autohotfix: cannot listen on the front socket: Permission denied\n"
    )
    assert loops[-1].closed


def test_board_ctx_and_import_cfg_defaults(tmp_path):
    assert board_app.ImportCfg(tmp_path, tmp_path).tunnel_ok is True
    ctx = board_app.BoardCtx(tmp_path, tmp_path, tmp_path, lambda: NOW, None)
    assert ctx.front_names == ()


def test_tls_dir_is_where_the_certificate_is_read(tmp_path, monkeypatch):
    """0078 r4 (amended 2026-12-05): the appliance passes its root-owned TLS dir explicitly;
    without --tls-dir the secrets dir stays the default (p24's non-appliance path)."""
    seen: list = []
    monkeypatch.setattr(
        tls,
        "read_cert",
        lambda d, **kw: (seen.append(Path(d)), tls.CertInfo("f", ("a",), (), "x"))[1],
    )
    sock = tmp_path / "s.sock"
    a = cli._parser().parse_args(_argv(tmp_path, sock, "--tls-dir", str(tmp_path / "tls")))
    _names, why = _cli_board._front_checks(a)
    assert why is None and seen == [tmp_path / "tls"]
    seen.clear()
    a = cli._parser().parse_args(_argv(tmp_path, sock))
    assert a.tls_dir is None
    _cli_board._front_checks(a)
    assert seen == [tmp_path / "secrets"]
