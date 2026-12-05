# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board behind a real nginx over HTTPS (decision 0077), on this machine only.

Runs only when ``AUTOHOTFIX_LAB_NGINX=1`` and ``nginx`` is on PATH (``openssl`` too, for
`tls-init`). Everything lives in ``tmp_path`` and on 127.0.0.1; nothing outside it is written.

1. `board tls-init --name lab.test --ip 127.0.0.1` makes the pair and prints the fingerprint.
2. `board nginx-conf` writes the config for two free unprivileged ports and the board's socket.
   A wrapper ``nginx.conf`` (pid, error log and temp paths in ``tmp_path``, `daemon off`)
   includes it, unedited. `nginx -t` passes on the wrapper.
3. `board passwd --stdin`, then `board serve --front-socket` (loopback port 0) on a config and
   state made by the engine tests' ``Env``; the socket appears with mode 0660.
4. nginx starts. Plain HTTP answers 301 to the HTTPS port. Over HTTPS, with the peer
   certificate's SHA-256 checked against the printed fingerprint before any byte is sent:
   once by name (SNI ``lab.test``, Host ``lab.test:<port>``) and once by IP (no SNI, Host
   ``127.0.0.1:<port>``), log in, post ``kill_set`` (a ``kill_set`` ledger row via the board),
   then ``kill_clear`` so the next pass can set it again. An unlisted Host is 421.
5. Both stop (SIGTERM); the board removes its socket.
"""

from __future__ import annotations

import contextlib
import grp
import hashlib
import http.client
import os
import pwd
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import pytest

from autohotfix.board import tls
from autohotfix.board.app import CSP, LOGIN_COOKIE, SESSION_COOKIE
from autohotfix.board.html import LIMITED_TITLE
from autohotfix.state.controls import KILL_CLEAR, KILL_SET
from tests.engine.test_run import Env, _doc
from tests.test_board_e2e import _forms

_LOCAL_NGINX = pytest.mark.skipif(
    os.environ.get("AUTOHOTFIX_LAB_NGINX") != "1" or shutil.which("nginx") is None,
    reason="AUTOHOTFIX_LAB_NGINX=1 not set or nginx not on PATH",
)
# Task 15: the same HTTPS assertions against a booted appliance image (test_image_boot_lab.py
# sets these after claiming it; by hand: the image's forwarded HTTPS URL on this machine, the
# address the console shows, the console's fingerprint and the admin password).
IMG_URL = os.environ.get("AUTOHOTFIX_LAB_IMAGE_URL", "")
IMG_HTTP_URL = os.environ.get("AUTOHOTFIX_LAB_IMAGE_HTTP_URL", "")
IMG_HOST = os.environ.get("AUTOHOTFIX_LAB_IMAGE_HOST", "")
IMG_FP = os.environ.get("AUTOHOTFIX_LAB_IMAGE_FP", "")
IMG_PW = os.environ.get("AUTOHOTFIX_LAB_IMAGE_PASSWORD", "")
_IMAGE = pytest.mark.skipif(
    not (IMG_URL and IMG_HOST and IMG_FP and IMG_PW),
    reason="AUTOHOTFIX_LAB_IMAGE_URL/_HOST/_FP/_PASSWORD not set (no booted image)",
)

REPO = Path(__file__).resolve().parents[2]
PW = "correct-horse-battery-example"
# the front lets 10 POSTs to /login per minute through per client (burst 5): one slot every 6 s
LIMIT_RETRY_S = 7.0
LIMIT_WAIT_S = 120.0
NAME, IP = "lab.test", "127.0.0.1"
WHO, WHY = "lab-example", "tls front lab check"
START_S = 20.0


def _cli(*argv: str, stdin: str | None = None) -> tuple[int, str, str]:
    r = subprocess.run([sys.executable, "-m", "autohotfix", *argv], input=stdin, cwd=REPO,
                       capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    return r.returncode, r.stdout, r.stderr


def _free_port() -> int:
    """A port free on both IPv4 and IPv6 (nginx-conf listens on both)."""
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind(("::", 0))
        return s.getsockname()[1]


def _ipv6_ok() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::", 0))
        return True
    except OSError:
        return False


def _wait(what: str, ok, procs) -> None:
    deadline = time.monotonic() + START_S
    while time.monotonic() < deadline:
        for p in procs:
            assert p.poll() is None, f"{what}: a process exited early ({p.args[0]})"
        if ok():
            return
        time.sleep(0.1)
    raise AssertionError(f"{what}: not ready after {START_S}s")


def _listening(port: int) -> bool:
    try:
        socket.create_connection((IP, port), timeout=1).close()
        return True
    except OSError:
        return False


def _stop(p: subprocess.Popen) -> int:
    """SIGTERM (nginx: the master stops its workers; the board: its Ctrl-C path) and wait. As
    a last resort SIGKILL the whole process group (each process is started in its own
    session), so no nginx worker outlives a killed master."""
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(30)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait(10)
            raise AssertionError(f"{p.args[0]} did not stop on SIGTERM") from None
    try:  # anything the process left behind in its group (nginx workers)
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return p.returncode


class _Pinned(http.client.HTTPSConnection):
    """TLS to 127.0.0.1 with the given SNI (None: none sent). The peer certificate's SHA-256
    must equal the fingerprint `tls-init` printed, before any request byte is sent; there is
    no CA check (the certificate is self-signed)."""

    def __init__(self, port: int, sni: str | None, fp: str, addr: str = IP):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        super().__init__(addr, port, timeout=30, context=ctx)
        self._sni, self._fp = sni, fp

    def connect(self):
        raw = socket.create_connection((self.host, self.port), self.timeout)
        tls = self._context.wrap_socket(raw, server_hostname=self._sni)
        der = tls.getpeercert(binary_form=True)
        h = hashlib.sha256(der).hexdigest().upper()
        if "SHA256:" + ":".join(h[i : i + 2] for i in range(0, 64, 2)) != self._fp:
            tls.close()
            raise AssertionError("the peer certificate is not the one tls-init printed")
        assert tls.version() in ("TLSv1.2", "TLSv1.3")
        self.sock = tls


class _Browser:
    """One cookie jar over the pinned connection; a POST carries the browser's Origin."""

    def __init__(self, port: int, sni: str | None, host: str, fp: str, addr: str = IP,
                 pw: str = PW):  # fmt: skip
        self.port, self.sni, self.host, self.fp, self.jar = port, sni, host, fp, {}
        self.addr, self.pw = addr, pw

    def go(self, method: str, path: str, form=None, host: str | None = None):
        host = host or self.host
        c = _Pinned(self.port, self.sni, self.fp, self.addr)
        hdrs = {"Host": host}
        if self.jar:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        body = urlencode(form).encode() if form is not None else None
        if method == "POST":
            hdrs["Origin"] = f"https://{host}"
        if body is not None:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            c.request(method, path, body=body, headers=hdrs)
            r = c.getresponse()
            raw = r.read().decode("utf-8")
            headers = r.getheaders()
        finally:
            c.close()
        for k, v in headers:
            if k.lower() == "set-cookie":
                name, _, rest = v.partition("=")
                val = rest.split(";")[0]
                self.jar[name] = val
                if not val:
                    self.jar.pop(name, None)
        return r.status, dict(headers), raw

    def login(self, wait_s: float = LIMIT_WAIT_S):
        """One login. The front's nginx allows a few POSTs to /login per client per minute (decision
        0077 r6) and every lab request comes from one address, so a 429 is waited out and the login
        tried again with a fresh form: the answer checked is always the board's, never the limit's.
        A 429 from the board's own lockout is waited out the same way, so this lab does not prove the
        limit or the lockout: their unit tests do (tests/board)."""
        deadline = time.monotonic() + wait_s
        while True:
            assert self.go("GET", "/login")[0] == 200
            r = self.go("POST", "/login", {"csrf": self.jar[LOGIN_COOKIE], "password": self.pw})
            if r[0] != 429:
                return r
            assert time.monotonic() < deadline, "the front's login limit never let this login in"
            time.sleep(LIMIT_RETRY_S)

    def act(self, name: str) -> str:
        ((fields, _),) = _forms(self.go("GET", "/")[2], name)
        status, h, _ = self.go("POST", f"/act/{name}", dict(fields) | {"by": WHO, "reason": WHY})
        assert status == 303 and h["Location"] == "/", (name, status)
        return self.go("GET", "/")[2]


def _wrapper(tmp: Path, conf: Path) -> Path:
    """nginx.conf for an unprivileged run: every path nginx writes is in `tmp`. As root, the
    workers run as this user so they can open the board's 0660 socket."""
    for d in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
        (tmp / "ngx" / d).mkdir(parents=True, exist_ok=True)
    who = ""
    if os.geteuid() == 0:
        who = f"user {pwd.getpwuid(os.geteuid()).pw_name} {grp.getgrgid(os.getegid()).gr_name};\n"
    t = tmp / "ngx"
    text = f"""{who}daemon off;
worker_processes 1;
pid {t}/nginx.pid;
error_log {t}/error.log info;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path {t}/body;
    proxy_temp_path {t}/proxy;
    fastcgi_temp_path {t}/fastcgi;
    uwsgi_temp_path {t}/uwsgi;
    scgi_temp_path {t}/scgi;
    include {conf};
}}
"""
    w = tmp / "nginx.conf"
    w.write_text(text)
    return w


def _rows(env: Env, kind: str):
    return [r for r in env.rows(kind) if r.payload.get("via") == "board"]


@_LOCAL_NGINX
def test_board_behind_nginx_over_https(tmp_path):
    """0077 r1-r5: the certificate, the generated config under a real nginx, the board on its
    socket; a login and an action over HTTPS pinned to the fingerprint, by name and by IP."""
    if not _ipv6_ok():
        pytest.skip("no IPv6 on this machine: the generated config listens on [::] too")
    (tmp_path / "e").mkdir()
    env = Env(tmp_path / "e", _doc())
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    run = tmp_path / "run"
    run.mkdir(mode=0o750)
    sock = run / "board.sock"
    if len(os.fsencode(sock)) > 107:
        pytest.skip("the socket path under tmp_path is over the 107-byte AF_UNIX limit: "
                    "set a shorter TMPDIR or --basetemp")  # fmt: skip
    https_port, http_port = _free_port(), _free_port()
    assert https_port != http_port

    rc, out, err = _cli("board", "tls-init", "--secrets-dir", str(sdir), "--name", NAME,
                        "--ip", IP)  # fmt: skip
    assert rc == 0, err
    (fp,) = [ln.split(" ", 1)[1] for ln in out.splitlines() if ln.startswith("fingerprint ")]
    assert fp.startswith("SHA256:") and len(fp) == 7 + 32 * 3 - 1
    conf = tmp_path / "board-nginx.conf"
    rc, _, err = _cli("board", "nginx-conf", "--secrets-dir", str(sdir), "--socket", str(sock),
                      "--https-port", str(https_port), "--http-port", str(http_port),
                      "--out", str(conf))  # fmt: skip
    assert rc == 0, err
    assert stat.S_IMODE(conf.stat().st_mode) == 0o644
    wrapper = _wrapper(tmp_path, conf)
    ngx = ["nginx", "-c", str(wrapper), "-p", str(tmp_path / "ngx"),
           "-e", str(tmp_path / "ngx" / "error.log")]  # fmt: skip
    t = subprocess.run([*ngx, "-t"], capture_output=True, text=True, timeout=60, check=False)
    assert t.returncode == 0, t.stderr

    assert _cli("board", "passwd", "--secrets-dir", str(sdir), "--stdin", stdin=PW + "\n")[0] == 0
    board_log = (tmp_path / "board.log").open("w")
    nginx_log = (tmp_path / "nginx.out").open("w")
    board = subprocess.Popen(
        [sys.executable, "-m", "autohotfix", "board", "serve", "--config-dir", str(env.cfg),
         "--state", str(env.state), "--secrets-dir", str(sdir), "--port", "0",
         "--front-socket", str(sock)],
        cwd=REPO, stdin=subprocess.DEVNULL, stdout=board_log, stderr=subprocess.STDOUT,
        start_new_session=True,
    )  # fmt: skip
    nginx = None
    rcs: list[int] = []
    try:
        # the ready line is written only after the mode and the group are set
        _wait("the board's socket", lambda: _ready(tmp_path / "board.log") and _connects(sock),
              [board])  # fmt: skip
        assert stat.S_IMODE(os.lstat(sock).st_mode) == 0o660
        nginx = subprocess.Popen(ngx, stdin=subprocess.DEVNULL, stdout=nginx_log,
                                 stderr=subprocess.STDOUT, start_new_session=True)  # fmt: skip
        _wait("nginx", lambda: _listening(https_port) and _listening(http_port), [board, nginx])

        # plain HTTP only redirects to the HTTPS port
        c = http.client.HTTPConnection(IP, http_port, timeout=30)
        c.request("GET", "/login", headers={"Host": f"{NAME}:{http_port}"})
        r = c.getresponse()
        r.read()
        c.close()
        assert r.status == 301 and r.getheader("Location") == f"https://{NAME}:{https_port}/login"

        for sni, name in ((NAME, NAME), (None, IP)):
            b = _Browser(https_port, sni, f"{name}:{https_port}", fp)
            assert b.go("GET", "/login", host=f"other.test:{https_port}")[0] == 421
            status, h, _ = b.login()
            assert status == 303 and h["Location"] == "/" and SESSION_COOKIE in b.jar, name
            before_set, before_clear = len(_rows(env, KILL_SET)), len(_rows(env, KILL_CLEAR))
            assert "done: kill switch set" in b.act("kill_set"), name
            (row,) = _rows(env, KILL_SET)[before_set:]
            assert (row.payload["by"], row.payload["reason"]) == (WHO, WHY)
            assert "done: kill switch cleared" in b.act("kill_clear"), name
            assert len(_rows(env, KILL_CLEAR)) == before_clear + 1
    finally:
        with contextlib.ExitStack() as stack:  # every stop runs even if an earlier one raises
            stack.callback(nginx_log.close)
            stack.callback(board_log.close)
            stack.callback(lambda: rcs.append(_stop(board)))
            if nginx is not None:
                stack.callback(_stop, nginx)
    (rc,) = rcs
    log = (tmp_path / "board.log").read_text()
    assert rc == 0, log
    assert "board: front socket ready (2 names)" in log
    assert NAME not in log and IP not in log.replace("serving on 127.0.0.1", "")
    assert not os.path.lexists(sock)


def _ready(log: Path) -> bool:
    return "board: front socket ready" in log.read_text(errors="replace")


def _connects(path: Path) -> bool:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(1)
        s.connect(str(path))
        return True
    except OSError:
        return False
    finally:
        s.close()


@_IMAGE
def test_image_front_over_https(tmp_path):
    """Task 15 (closes plan 24's "never ran against real nginx"): the appliance image's own nginx
    and board. Plain HTTP only redirects; over HTTPS pinned to the console's fingerprint, by the
    address (no SNI) and by each DNS name the certificate carries (SNI + Host): an unlisted Host
    is 421, the static CSS answers before any login, `/` asks for a login, a wrong password does
    not log in, the right one does, and the session reads the home page and logs out."""
    u = urlsplit(IMG_URL)
    assert u.scheme == "https" and u.hostname and u.port, IMG_URL
    addr, port = u.hostname, u.port
    if IMG_HTTP_URL:
        h = urlsplit(IMG_HTTP_URL)
        c = http.client.HTTPConnection(h.hostname, h.port, timeout=30)
        c.request("GET", "/login", headers={"Host": f"{IMG_HOST}:{h.port}"})
        r = c.getresponse()
        r.read()
        c.close()
        assert r.status == 301 and r.getheader("Location") == f"https://{IMG_HOST}/login"
    dns = _cert_dns(tmp_path, addr, port)
    assert dns, "the appliance certificate carries its host name"
    for sni, name in [(None, IMG_HOST)] + [(n, n) for n in dns]:
        b = _Browser(port, sni, f"{name}:{port}", IMG_FP, addr, IMG_PW)
        assert b.go("GET", "/login", host=f"other.test:{port}")[0] == 421, name
        st, _, css = b.go("GET", "/static/board.css")
        assert st == 200 and css, name
        st, h, _ = b.go("GET", "/")
        assert st == 303 and h["Location"] == "/login", name
        bad = _Browser(port, sni, f"{name}:{port}", IMG_FP, addr, IMG_PW + "-wrong")
        st, _, body = bad.login()
        # the board's own refusal (200 + the form again), never a limit or an error page
        assert st == 200 and "wrong password" in body and SESSION_COOKIE not in bad.jar, name
        st, h, _ = b.login()
        assert st == 303 and h["Location"] == "/" and SESSION_COOKIE in b.jar, name
        st, _, page = b.go("GET", "/")
        assert st == 200 and "<main>" in page, name
        m = re.search(r'action="/logout"><input type="hidden" name="csrf" value="([^"]+)"', page)
        assert m, name
        st, h, _ = b.go("POST", "/logout", {"csrf": m.group(1)})
        assert st == 303 and h["Location"] == "/login", name
        assert b.go("GET", "/")[0] == 303, name
    b = _Browser(port, None, f"{IMG_HOST}:{port}", IMG_FP, addr, IMG_PW)
    for path in ("/favicon.ico", "/static/mark.svg"):  # the tab icon, before any login
        st, h, svg = b.go("GET", path)
        assert st == 200 and h["Content-Type"] == "image/svg+xml" and svg.startswith("<svg"), path
    # Last: trip the front's limit on purpose (it spends the shared zone; later lab steps wait it
    # out). nginx's 429 is the branded page with the board's headers, from nginx itself.
    for _ in range(40):
        st, h, page = b.go("POST", "/login", {"csrf": "x", "password": "x"})
        if st == 429:
            break
    assert st == 429, "40 quick POSTs never reached the front's limit"
    assert f"<title>{LIMITED_TITLE} - autohotfix</title>" in page and "/static/board.css" in page
    assert h["Content-Type"].startswith("text/html")
    assert h["Content-Security-Policy"] == CSP and h["X-Content-Type-Options"] == "nosniff"


def _cert_dns(tmp: Path, addr: str, port: int) -> list[str]:
    """The DNS names of the served certificate (pinned to IMG_FP before it is read)."""
    c = _Pinned(port, None, IMG_FP, addr)
    try:
        c.connect()
        der = c.sock.getpeercert(binary_form=True)
    finally:
        c.close()
    p = tmp / "served.crt"
    p.write_text(ssl.DER_cert_to_PEM_cert(der))
    return list(tls._read_crt(p).dns)
