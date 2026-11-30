# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`board serve`: loopback only, a request log without client data, a bounded socket wait
(decisions 0067 r7 r8, 0044, 0068)."""

from __future__ import annotations

import http.client
import socket
import threading

import pytest

from autohotfix import cli
from autohotfix.board import serve


def _app(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", "2")])
    return [b"ok"]


class Running:
    def __init__(self, **kw):
        self.server = serve.make_server("127.0.0.1", 0, _app, **kw)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
        assert not self.thread.is_alive()


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.10", "::", "localhost", ""])
def test_non_loopback_listen_refused(host, monkeypatch, capsys, tmp_path):
    """decision 0067 r7: anything but 127.0.0.1 and ::1 is refused, and the CLI exits 2
    before it binds a socket."""
    with pytest.raises(ValueError):
        serve.check_listen(host)
    serve.check_listen("127.0.0.1")
    serve.check_listen("::1")
    monkeypatch.setattr(serve, "make_server", lambda *a, **k: pytest.fail("bound a socket"))
    d = str(tmp_path)
    argv = ["board", "serve", "--config-dir", d, "--state", d, "--secrets-dir", d, "--listen", host]
    assert cli.main(argv) == 2
    assert capsys.readouterr().err == "autohotfix: the board listens on 127.0.0.1 or ::1 only\n"


def test_serve_bad_argument_never_echoed(capsys):
    """decision 0067 r1: a bad `board serve` argument gets the fixed message, not the value."""
    with pytest.raises(SystemExit) as e:
        cli.main(["board", "serve", "--port", "sentinel-port-value"])
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "sentinel-port-value" not in err and "bad arguments" in err


def test_request_log_has_no_client_or_query(capsys):
    """decision 0067 r8: the log line is method, path and status; no query string, cookie,
    client address or header value."""
    with Running() as s:
        c = http.client.HTTPConnection("127.0.0.1", s.port)
        c.request("GET", "/hosts?secret=sentinel-query", headers={"Cookie": "ahf=sentinel-cookie"})
        assert c.getresponse().status == 200
        c.close()
    err = capsys.readouterr().err
    assert "board: GET /hosts 200\n" in err
    for bad in ("sentinel-query", "sentinel-cookie", "127.0.0.1", "secret", "[", "HTTP/1"):
        assert bad not in err


def test_short_body_does_not_pin_a_thread(capsys):
    """decision 0067 r7: a body shorter than its Content-Length ends at the socket timeout; the
    connection is closed by the server and nothing is logged beyond a fixed line."""
    with Running(timeout=0.3) as s:
        sock = socket.create_connection(("127.0.0.1", s.port), timeout=10)
        sock.sendall(b"POST /login HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\nab")
        data = b""
        while chunk := sock.recv(4096):  # blocks until the server gives up and closes
            data += chunk
        sock.close()
    assert b"Traceback" not in data
    assert "Traceback" not in capsys.readouterr().err


class _Fake:
    server_port = 1

    def serve_forever(self):
        raise KeyboardInterrupt

    def server_close(self):
        pass


def _serve_with(monkeypatch, cfg_dir, tmp_path):
    monkeypatch.setattr(serve, "make_server", lambda *a, **k: _Fake())
    d = str(tmp_path)
    return cli.main(
        ["board", "serve", "--config-dir", str(cfg_dir), "--state", d, "--secrets-dir", d]
    )


def test_serve_warns_address_named_ids(monkeypatch, capsys, tmp_path):
    """decision 0072 r7: an id that contains an address is named once at start."""
    from tests.board._pages_env import APP, _doc, _host, make

    env = make(tmp_path, _doc([_host("h-192.0.2.10", "192.0.2.10", [APP])]))
    assert _serve_with(monkeypatch, env.cfg, tmp_path) == 0
    lines = capsys.readouterr().err.splitlines()
    warn = [x for x in lines if "contains an address" in x]
    want = (
        "board: host or hypervisor id h-192.0.2.10 contains an address; the /setup mask "
        "cannot hide it on other pages; rename it in the config"
    )
    assert warn == [want]


def test_serve_starts_when_config_unloadable(monkeypatch, capsys, tmp_path):
    """An empty or invalid config dir gives no warning; the board still starts."""
    empty = tmp_path / "empty"
    empty.mkdir()
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "v1.json").write_text("{not json")
    for d in (empty, bad):
        assert _serve_with(monkeypatch, d, tmp_path) == 0
        err = capsys.readouterr().err
        assert "serving on" in err and "contains an address" not in err
