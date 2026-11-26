# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Real TLS against a local server: the pin is checked before any request byte (decision 0050)."""

import hashlib
import http.server
import shutil
import ssl
import subprocess
import threading

import pytest

from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.https import CertMismatch, PinnedHttps

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


def test_real_tls_pin_against_local_server(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-keyout",
            str(key),
            "-out",
            str(crt),
        ],
        check=True,
        capture_output=True,
    )
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_address[1]
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(crt.read_text())).digest()
    try:
        st, _h, body = PinnedHttps("127.0.0.1", port, pin, timeout_s=5).request(
            "GET", "/good", {}, None
        )
        assert (st, body) == (200, b"ok") and seen == ["/good"]
        with pytest.raises(CertMismatch):
            PinnedHttps("127.0.0.1", port, b"\x01" * 32, timeout_s=5).request(
                "GET", "/bad", {}, None
            )
        assert seen == ["/good"]
        with pytest.raises(HvFailed):
            PinnedHttps("127.0.0.1", 1, pin, timeout_s=1).request("GET", "/", {}, None)
    finally:
        srv.shutdown()
        srv.server_close()
