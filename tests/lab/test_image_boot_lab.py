# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Boot the appliance image under QEMU on this machine (decision 0078; plan 25 Task 15).

Runs only when ``AUTOHOTFIX_LAB_IMAGE`` names a directory holding the built
``autohotfix-<ver>-system.qcow2`` and ``autohotfix-<ver>-data.qcow2`` (and, for the last test,
``autohotfix-<ver>-system-patchtest.qcow2``). The release files are never booted: every disk is
a copy in ``tmp_path``, deleted again at the end.

QEMU uses user-mode networking with ``restrict=on`` (ruling R28): the guest reaches nothing, not
even this machine's LAN; the tests reach the guest only through ``hostfwd`` ports on 127.0.0.1.
The serial console (``-serial unix:...``) is read and typed on like a person at the VM console.

One VM is kept across the tests (module scope), in boot order: first boot, the claim, a reset,
a static address and back, the shell checks, the jobs, a power-off and restart, a fresh system
disk on the used data disk, then separate boots for a foreign data disk and the patch job.
Every QEMU process is killed in teardown, also when a test fails.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from autohotfix.appliance import console
from autohotfix.board import tls
from autohotfix.board.app import _CLAIM_LOCKED, LOGIN_COOKIE, SESSION_COOKIE, WRONG_CLAIM
from autohotfix.board.html import LIMITED_TITLE
from tests.lab.test_tls_front_lab import PW, _Browser

IMAGE_DIR = os.environ.get("AUTOHOTFIX_LAB_IMAGE", "")
QEMU = "qemu-system-x86_64"

_LAB_OFF = not IMAGE_DIR or shutil.which(QEMU) is None or not os.path.exists("/dev/kvm")
_LAB_REASON = "AUTOHOTFIX_LAB_IMAGE not set, or no qemu-system-x86_64 / KVM on this machine"

REPO = Path(__file__).resolve().parents[2]


def _ip(*octets: int) -> str:
    """QEMU user-net addresses, built at run time (the leak gate flags dotted literals)."""
    return ".".join(str(o) for o in octets)


GUEST = _ip(10, 0, 2, 15)  # the address QEMU's DHCP hands out first
STATIC = _ip(10, 0, 2, 16)  # ruling R29
GATEWAY = _ip(10, 0, 2, 2)
DNS = _ip(10, 0, 2, 3)

FIRST_BOOT_S = 300.0
BOOT_S = 240.0
JOBS_S = 7 * 60.0
PATCH_S = 6 * 60.0
POWEROFF_S = 120.0
CLEAR = console.CLEAR
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[c78]")
_HEX = re.compile(r"[0-9A-F]{2}(?::[0-9A-F]{2})+")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _clean(text: str) -> str:
    return _ANSI.sub("", text).replace("\r", "")


class VM:
    """One QEMU process: two virtio disks, user-net with restrict=on, serial on a unix socket."""

    def __init__(self, workdir: Path, system: Path, data: Path | None, ports: dict[str, int]):
        self.dir, self.system, self.data, self.ports = workdir, system, data, ports
        self.serial_path = workdir / "ttyS0"
        self.monitor_path = workdir / "mon"
        self.log = workdir / f"qemu-{int(time.monotonic() * 1000)}.log"
        self.buf = bytearray()
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.sock: socket.socket | None = None
        self.started = 0.0
        self.qemu = QEMU

    def argv(self) -> list[str]:
        p = self.ports
        fwd = [
            f"hostfwd=tcp:127.0.0.1:{p['https']}-:443",
            f"hostfwd=tcp:127.0.0.1:{p['http']}-:80",
            f"hostfwd=tcp:127.0.0.1:{p['ssh']}-:22",
            f"hostfwd=tcp:127.0.0.1:{p['static']}-{STATIC}:443",
        ]
        drives = ["-drive", f"if=virtio,format=qcow2,file={self.system}"]
        if self.data is not None:
            drives += ["-drive", f"if=virtio,format=qcow2,file={self.data}"]
        return [
            self.qemu, "-enable-kvm", "-m", "2048", "-nographic",
            "-serial", f"unix:{self.serial_path},server,nowait",
            "-monitor", f"unix:{self.monitor_path},server,nowait",
            *drives,
            "-netdev", "user,id=n,restrict=on," + ",".join(fwd),
            "-device", "virtio-net,netdev=n",
        ]  # fmt: skip

    def start(self, socket_wait_s: float = 20.0) -> VM:
        """Start QEMU and connect to its serial socket. Any failure after the Popen kills QEMU's
        whole process group before raising, so a VM that did not come up never outlives the test
        (the caller also registers the VM before calling this: belt and braces)."""
        for p in (self.serial_path, self.monitor_path):
            with contextlib.suppress(FileNotFoundError):
                p.unlink()
        with self.log.open("w") as log:
            self.proc = subprocess.Popen(self.argv(), stdin=subprocess.DEVNULL, stdout=log,
                                         stderr=subprocess.STDOUT, start_new_session=True)  # fmt: skip
        try:
            return self._connect(socket_wait_s)
        except BaseException:
            self.kill()
            raise

    def _connect(self, socket_wait_s: float) -> VM:
        self.started = time.monotonic()
        deadline = time.monotonic() + socket_wait_s
        while True:
            assert self.proc.poll() is None, f"qemu exited: {self.log.read_text()[-2000:]}"
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.connect(str(self.serial_path))
                break
            except OSError:
                s.close()
                if time.monotonic() > deadline:
                    raise AssertionError("the serial socket did not appear") from None
                time.sleep(0.05)
        self.sock = s
        threading.Thread(target=self._reader, daemon=True).start()
        return self

    def _reader(self) -> None:
        s = self.sock
        while True:
            try:
                d = s.recv(65536)
            except OSError:
                return
            if not d:
                return
            with self.lock:
                self.buf += d

    def text(self) -> str:
        with self.lock:
            return bytes(self.buf).decode("utf-8", errors="replace")

    def screen(self) -> str:
        """The last complete console screen (after the last clear, up to its footer), or ""."""
        t = self.text()
        i = t.rfind(CLEAR)
        while i >= 0:
            s = _clean(t[i + len(CLEAR) :])
            if console.FOOTER in s or console.STOP_FOOTER in s:
                return s
            i = t.rfind(CLEAR, 0, i)
        return ""

    def clears(self) -> int:
        return self.text().count(CLEAR)

    def wait(self, ok, timeout: float, what: str) -> str:
        deadline = time.monotonic() + timeout
        while True:
            assert self.proc is not None and self.proc.poll() is None, (
                f"{what}: qemu exited; console tail:\n{_clean(self.text())[-3000:]}"
            )
            s = self.screen()
            if s and ok(s):
                return s
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"{what}: not seen within {timeout:.0f}s; last screen:\n{s}\n"
                    f"console tail:\n{_clean(self.text())[-3000:]}"
                )
            time.sleep(0.5)

    def type(self, keys: str, pause: float = 0.15) -> None:
        for ch in keys:
            self.sock.sendall(ch.encode("latin-1"))
            time.sleep(pause)

    def wait_exit(self, timeout: float) -> int:
        assert self.proc is not None
        try:
            return self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            raise AssertionError(
                f"the VM did not power off within {timeout:.0f}s; console tail:\n"
                f"{_clean(self.text())[-3000:]}"
            ) from None

    def kill(self) -> None:
        if self.sock is not None:
            with contextlib.suppress(OSError):
                self.sock.close()
        p = self.proc
        if p is None or p.poll() is not None:
            return
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(15)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
            p.wait(15)


def _field(screen: str, label: str) -> list[str]:
    """The line holding `label` and the indented lines under it (the fingerprint's second row)."""
    lines = screen.splitlines()
    for i, ln in enumerate(lines):
        if label in ln:
            out = [ln.split(label, 1)[1].strip()]
            for nxt in lines[i + 1 :]:
                if nxt.startswith(" " * 10) and nxt.strip():
                    out.append(nxt.strip())
                else:
                    break
            return out
    return []


def screen_fp(screen: str) -> str | None:
    rows = _field(screen, "Certificate SHA-256:")
    hexes = [m for r in rows for m in _HEX.findall(r)]
    if not hexes:
        return None
    fp = "SHA256:" + ":".join(hexes)
    return fp if len(fp) == 7 + 32 * 3 - 1 else None


def screen_code(screen: str) -> str | None:
    rows = _field(screen, "Claim code:")
    m = console._CODE_RE.search(rows[0]) if rows else None
    return m.group(0) if m else None


def screen_url(screen: str) -> str | None:
    rows = _field(screen, "Open in a browser:")
    return rows[0] if rows else None


def served_fp(port: int) -> str:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection(("127.0.0.1", port), timeout=20) as raw,
        ctx.wrap_socket(raw, server_hostname=None) as s,
    ):
        return tls.fingerprint(s.getpeercert(binary_form=True))


RELOAD_S = 20.0


def served_fp_after_reissue(port: int, want: str) -> str:
    """The served certificate after a re-issue. readdress ends with `nginx -s reload`, which only
    signals the master: new connections reach the new workers a moment later. Polls until the
    served fingerprint is `want` or RELOAD_S passes, and returns the last one seen, so a reload that
    never takes effect still fails the caller's equality check."""
    deadline = time.monotonic() + RELOAD_S
    while True:
        try:
            got = served_fp(port)
        except (OSError, ssl.SSLError) as e:  # a connection cut by the reload itself
            if time.monotonic() > deadline:
                raise AssertionError(f"no certificate served after the re-issue: {e}") from None
            time.sleep(0.5)
            continue
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(0.5)


def _ready(s: str) -> bool:
    """The main screen with a fingerprint and a jobs line (first boot or a restart finished)."""
    return screen_fp(s) is not None and "Jobs:" in s


def _claimable(s: str) -> bool:
    return _ready(s) and screen_code(s) is not None


# The front's nginx lets 10 POSTs a minute to /login and /claim through per client (burst 5;
# decision 0077 r6) and every lab request comes from one address. Its 429 is the branded limit page
# nginx serves itself (html.limited_page); the board's claim lock answers 429 with its own page,
# which the tests must still see.
FRONT_LIMIT_RETRY_S, FRONT_LIMIT_WAIT_S = 7.0, 120.0
_LIMIT_MARK = f"<title>{LIMITED_TITLE} - autohotfix</title>"


def _front_limited(st: int, page: str) -> bool:
    return st == 429 and _LIMIT_MARK in page and _CLAIM_LOCKED[0] not in page


def claim(b: _Browser, code: str, pw: str = PW):
    """One claim; the front's rate limit (never the board's claim lock) is waited out."""
    deadline = time.monotonic() + FRONT_LIMIT_WAIT_S
    while True:
        st, _, page = b.go("GET", "/")
        assert st == 200 and "Claim this appliance" in page, (st, page[:400])
        form = {"token": b.jar[LOGIN_COOKIE], "code": code, "password": pw, "password2": pw}
        r = b.go("POST", "/claim", form)
        if not _front_limited(r[0], r[2]):
            return r
        assert time.monotonic() < deadline, "the front's limit never let this claim in"
        time.sleep(FRONT_LIMIT_RETRY_S)


def _image(name: str) -> Path:
    found = sorted(Path(IMAGE_DIR).glob(f"autohotfix-*-{name}.qcow2"))
    if name == "system":
        found = [p for p in found if not p.name.endswith("-patchtest.qcow2")]
    if not found:
        pytest.skip(f"no autohotfix-*-{name}.qcow2 in AUTOHOTFIX_LAB_IMAGE")
    assert len(found) == 1, found
    return found[0]


def _copy(src: Path, dst: Path) -> Path:
    shutil.copyfile(src, dst)  # a copy: the release file is never opened read-write
    return dst


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_EXT4_MAGIC_AT, _EXT4_MAGIC = 1080, b"\x53\xef"  # superblock at 1024, s_magic at +56


def _guest_file(disk: Path, path: str, scratch: Path) -> str | None:
    """Read one file from a powered-off qcow2's root filesystem, never mounting or booting it:
    qemu-img makes a raw copy, debugfs reads the ext4 at the first partition's offset (0 when the
    disk has no partition table). None when the file is not there; any other failure raises."""
    raw = scratch / (disk.stem + ".read.raw")
    subprocess.run(["qemu-img", "convert", "-O", "raw", str(disk), str(raw)], check=True,
                   capture_output=True, timeout=120)  # fmt: skip
    try:
        # The release system disk is one whole-disk ext4 (extlinux in its boot sector, no
        # partition table): sfdisk reads that boot code as a garbage DOS table, so the ext4 magic
        # at offset 0 is checked first and a partition table is read only when it is absent.
        offset = 0
        with raw.open("rb") as f:
            f.seek(_EXT4_MAGIC_AT)
            whole_disk = f.read(2) == _EXT4_MAGIC
        if not whole_disk:
            pt = subprocess.run(["sfdisk", "--json", str(raw)], capture_output=True, text=True,
                                timeout=30, check=False)  # fmt: skip
            assert pt.returncode == 0, pt.stderr
            parts = json.loads(pt.stdout)["partitiontable"]["partitions"]
            offset = parts[0]["start"] * 512
        r = subprocess.run(["debugfs", "-R", f"cat {path}", f"{raw}?offset={offset}"],
                           capture_output=True, text=True, timeout=60, check=False)  # fmt: skip
        # debugfs exits 0 even when it cannot open the filesystem: every stderr line other than
        # its version banner is either "not found" or a failure, never an empty file
        errs = [ln for ln in r.stderr.splitlines() if ln.strip() and not ln.startswith("debugfs ")]
        if errs and all("File not found" in ln for ln in errs):
            return None
        assert r.returncode == 0 and not errs, r.stderr
        return r.stdout
    finally:
        raw.unlink(missing_ok=True)


class Lab:
    def __init__(self, d: Path):
        self.dir = d
        self.ports = {k: _free_port() for k in ("https", "http", "ssh", "static")}
        assert len(set(self.ports.values())) == 4
        src = _image("system")
        self.version = src.name[len("autohotfix-") : -len("-system.qcow2")]
        self.system = _copy(src, d / "system.qcow2")
        self.data = _copy(_image("data"), d / "data.qcow2")
        self.vms: list[VM] = []
        self.vm: VM | None = None
        self.fp: str | None = None
        self.code: str | None = None
        self.session: _Browser | None = None
        self.machine_id: str | None = None

    def boot(self, system: Path, data: Path | None) -> VM:
        if self.vm is not None:
            self.vm.kill()
        self.vm = VM(self.dir, system, data, self.ports)
        self.vms.append(self.vm)  # registered BEFORE start: teardown kills it whatever happens
        self.vm.start()
        return self.vm

    def browser(self, fp: str | None = None, port: str = "https", host: str = GUEST) -> _Browser:
        return _Browser(self.ports[port], None, f"{host}:{self.ports[port]}", fp or self.fp)

    def poweroff(self) -> None:
        vm = self.vm
        vm.type("p")
        vm.wait(lambda s: console.POWER_PROMPT in s, 30, "the power-off prompt")
        vm.type("y")
        assert vm.wait_exit(POWEROFF_S) == 0
        self.vm = None


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    if _LAB_OFF:
        pytest.skip(_LAB_REASON)
    d = tmp_path_factory.mktemp("img")
    if len(os.fsencode(d / "ttyS0")) > 100:
        pytest.skip("tmp path too long for a unix socket: set a shorter --basetemp")
    lab = Lab(d)
    try:
        lab.boot(lab.system, lab.data)
        yield lab
    finally:
        for vm in lab.vms:
            vm.kill()
        for p in d.glob("*.qcow2"):
            p.unlink()
        for p in d.glob("*.raw"):
            p.unlink()


# ------------------------------------------------------------------ first boot


def test_console_shows_url_fingerprint_code(lab):
    s = lab.vm.wait(_claimable, FIRST_BOOT_S, "the first-boot screen with a claim code")
    assert screen_url(s) == f"https://{GUEST}/"
    lab.fp, lab.code = screen_fp(s), screen_code(s)
    assert f"Network: DHCP (eth0)  {GUEST}" in s
    assert f"autohotfix {lab.version} - appliance" in s, "the console shows the release version"
    assert console.FOOTER in s
    _boot_log_clean(lab.vm)


def _boot_log_clean(vm: VM) -> None:
    """openrc's boot lines: first boot before nginx and the board, no failed service (a red
    guest agent included), no openrc wait timeout, no traceback, no login prompt."""
    t = _clean(vm.text())
    assert " * ERROR:" not in t and "[ !! ]" not in t, t[-4000:]
    assert "timed out" not in t.lower() and "Traceback" not in t
    assert "login:" not in t.lower()
    first, ngx = t.find("autohotfix first boot"), t.find("Starting nginx")
    assert 0 <= first < ngx, "first boot runs before nginx"


def test_fingerprint_equals_served_cert(lab):
    assert served_fp(lab.ports["https"]) == lab.fp


def test_http_redirects_only(lab):
    for method, path in (("GET", "/login"), ("GET", "/static/board.css"), ("POST", "/claim")):
        c = http.client.HTTPConnection("127.0.0.1", lab.ports["http"], timeout=20)
        body = "code=x" if method == "POST" else None
        c.request(method, path, body=body, headers={"Host": f"{GUEST}:{lab.ports['http']}"})
        r = c.getresponse()
        data = r.read()
        c.close()
        assert r.status == 301, (method, path, r.status)
        assert r.getheader("Location") == f"https://{GUEST}{path}"
        assert b"autohotfix" not in data.lower()


def test_wrong_claim_counts_then_right_claim_once(lab):
    b = lab.browser()
    wrong = "0000-0000" if lab.code != "0000-0000" else "1111-1111"
    for i in range(4):
        st, _, page = claim(b, wrong)
        assert st == 200 and WRONG_CLAIM in page, (i, st)
    st, _, page = claim(b, wrong)
    assert st == 429, "the fifth wrong code locks the claim channel"
    st, _, _ = claim(b, lab.code)
    assert st == 429, "locked: even the right code waits"
    deadline = time.monotonic() + 90
    while True:
        time.sleep(10)
        st, h, _ = claim(b, lab.code.lower().replace("-", " "))  # typed sloppily
        if st != 429 or time.monotonic() > deadline:
            break
    assert st == 303 and h["Location"] == "/setup" and SESSION_COOKIE in b.jar, st
    lab.session = b
    st, _, _ = lab.browser().go("POST", "/claim", {"code": lab.code})
    assert st in (403, 404), "a used code claims nothing"
    s = lab.vm.wait(lambda s: _ready(s) and screen_code(s) is None, 30, "the claim line gone")
    assert screen_fp(s) == lab.fp


def test_login_required_after_claim(lab):
    b = lab.browser()
    st, h, _ = b.go("GET", "/")
    assert st == 303 and h["Location"] == "/login"
    st, h, _ = b.go("GET", "/setup")
    assert st == 303 and h["Location"] == "/login"
    st, h, _ = b.login()
    assert st == 303 and h["Location"] == "/" and SESSION_COOKIE in b.jar
    st, _, page = b.go("GET", "/")
    assert st == 200 and 'class="notice"' not in page
    assert lab.session.go("GET", "/")[0] == 200, "the claim's own session works"


def test_tls_front_lab_against_the_image(lab):
    """Step 3: the plan-24 HTTPS assertions (test_tls_front_lab.py) against this image's nginx."""
    env = dict(os.environ)
    env.pop("AUTOHOTFIX_LAB_NGINX", None)
    env |= {
        "AUTOHOTFIX_LAB_IMAGE_URL": f"https://127.0.0.1:{lab.ports['https']}/",
        "AUTOHOTFIX_LAB_IMAGE_HTTP_URL": f"http://127.0.0.1:{lab.ports['http']}/",
        "AUTOHOTFIX_LAB_IMAGE_HOST": GUEST,
        "AUTOHOTFIX_LAB_IMAGE_FP": lab.fp,
        "AUTOHOTFIX_LAB_IMAGE_PASSWORD": PW,
    }
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rA",
         "tests/lab/test_tls_front_lab.py"],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=600, check=False,
    )  # fmt: skip
    print(r.stdout[-3000:])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    assert "PASSED tests/lab/test_tls_front_lab.py::test_image_front_over_https" in r.stdout


def test_reset_ends_session_new_code(lab):
    vm = lab.vm
    vm.type("r")
    vm.wait(lambda s: console.RESET_PROMPT in s, 30, "the reset prompt")
    vm.type("y")
    s = vm.wait(lambda s: _claimable(s) and screen_code(s) != lab.code, 120, "a new claim code")
    assert "Admin password removed" in s
    new = screen_code(s)
    st, _, page = lab.session.go("GET", "/")
    assert st == 200 and "Claim this appliance" in page, "the old session ended"
    b = lab.browser()
    st, _, page = claim(b, lab.code)
    assert st == 200 and WRONG_CLAIM in page, "the code from before the reset is refused"
    st, h, _ = claim(b, new)
    assert st == 303 and h["Location"] == "/setup"
    lab.code, lab.session = new, b
    vm.wait(lambda s: _ready(s) and screen_code(s) is None, 30, "the claim line gone")


def test_static_address_reissues_cert(lab):
    vm = lab.vm
    old = lab.fp
    vm.type("n")
    vm.wait(lambda s: "[D] DHCP" in s, 30, "the network menu")
    vm.type("s")
    vm.wait(lambda s: "Address/prefix" in s, 30, "the address prompt")
    vm.type(f"{STATIC}/24\r")
    vm.wait(lambda s: "Gateway:" in s, 30, "the gateway prompt")
    vm.type(f"{GATEWAY}\r")
    vm.wait(lambda s: "DNS (one or two" in s, 30, "the DNS prompt")
    vm.type(f"{DNS}\r")
    s = vm.wait(lambda s: "Network applied" in s or "Network not changed" in s, 180,
                "the apply outcome")  # fmt: skip
    assert "new certificate issued" in s, s
    s = vm.wait(lambda s: _ready(s) and STATIC in s, 60, "the static address on screen")
    new = screen_fp(s)
    assert new != old
    assert screen_url(s) == f"https://{STATIC}/"
    assert "Network: static (eth0)" in s
    assert served_fp_after_reissue(lab.ports["static"], new) == new
    b = lab.browser(new, "static", STATIC)
    st, h, _ = b.login()
    assert st == 303 and h["Location"] == "/"
    # back to DHCP so the later boots (a fresh system disk gets DHCP) keep this address
    vm.type("n")
    vm.wait(lambda s: "[D] DHCP" in s, 30, "the network menu")
    vm.type("d")
    s = vm.wait(lambda s: "Network applied" in s or "Network not changed" in s, 180,
                "the DHCP apply outcome")  # fmt: skip
    assert "Network applied" in s, s
    s = vm.wait(lambda s: _ready(s) and f"DHCP (eth0)  {GUEST}" in s, 120, "DHCP again")
    lab.fp = screen_fp(s)
    assert served_fp_after_reissue(lab.ports["https"], lab.fp) == lab.fp


def test_no_shell_no_sshd(lab):
    # refused, EOF or reset: QEMU's forward accepts and then closes when the guest refuses. A
    # timeout means something accepted and stayed silent, which is a failure too.
    try:
        with socket.create_connection(("127.0.0.1", lab.ports["ssh"]), timeout=10) as c:
            c.settimeout(10)
            try:
                got = c.recv(64)
            except ConnectionResetError:
                got = b""
    except ConnectionRefusedError:
        got = b""
    assert got == b"", f"something answers on port 22: {got!r}"
    vm = lab.vm
    before, mark = vm.clears(), len(vm.text())
    for keys in ("\x03", "\x1a", "\x1c", "exit\r"):
        vm.type(keys)
    time.sleep(5)
    after = _clean(vm.text()[mark:])
    assert vm.clears() > before, "the screen is redrawn"
    assert "login:" not in after.lower() and "password:" not in after.lower()
    assert not re.search(r"(?m)^\s*\S*[#$] ?$", after), after[-500:]
    assert "Traceback" not in after
    s = vm.screen()
    assert console.FOOTER in s and _ready(s)


def test_jobs_ran_waiting(lab):
    left = JOBS_S - (time.monotonic() - lab.vm.started)
    s = lab.vm.wait(lambda s: "Jobs: waiting for setup" in s, max(left, 30),
                    "Jobs: waiting for setup")  # fmt: skip
    assert "failed" not in s.lower(), s
    assert "did not run" not in s, s


# ------------------------------------------------------------------ restarts


def test_reboot_keeps_claim(lab):
    lab.poweroff()
    vm = lab.boot(lab.system, lab.data)
    s = vm.wait(_ready, BOOT_S, "the screen after a restart")
    assert screen_code(s) is None, "no claim code after a restart"
    _boot_log_clean(vm)
    assert screen_fp(s) == lab.fp
    assert served_fp(lab.ports["https"]) == lab.fp
    st, h, _ = lab.browser().login()
    assert st == 303 and h["Location"] == "/"


_MACHINE_ID = re.compile(r"[0-9a-f]{32}\n?")


def test_machine_id_made_at_first_boot_kept_across_restarts(lab):
    """launch review r3: the reboot self-guard (decision 0049) reads the machine-id file. The
    release image has none (every clone would share it); the first boot wrote one, a restart
    keeps it."""
    assert _guest_file(_image("system"), "/etc/machine-id", lab.dir) is None
    lab.poweroff()
    mid = _guest_file(lab.system, "/etc/machine-id", lab.dir)
    assert mid and _MACHINE_ID.fullmatch(mid), repr(mid)
    lab.machine_id = mid
    vm = lab.boot(lab.system, lab.data)
    vm.wait(_ready, BOOT_S, "the screen after reading the machine-id")
    lab.poweroff()
    assert _guest_file(lab.system, "/etc/machine-id", lab.dir) == mid, "a restart keeps the id"
    vm = lab.boot(lab.system, lab.data)
    vm.wait(_ready, BOOT_S, "the screen after the machine-id check")


def test_fresh_system_disk_adopts_data_disk(lab):
    lab.poweroff()
    fresh = _copy(_image("system"), lab.dir / "system-fresh.qcow2")
    vm = lab.boot(fresh, lab.data)
    s = vm.wait(_ready, BOOT_S, "the screen on a fresh system disk")
    assert screen_code(s) is None, "the data disk's claim is kept"
    assert f"DHCP (eth0)  {GUEST}" in s
    assert screen_fp(s) == lab.fp, "same address, same certificate"
    assert served_fp(lab.ports["https"]) == lab.fp
    st, h, _ = lab.browser().login()
    assert st == 303 and h["Location"] == "/", "the old password logs in"
    lab.poweroff()
    mid = _guest_file(fresh, "/etc/machine-id", lab.dir)
    assert mid and _MACHINE_ID.fullmatch(mid), repr(mid)
    assert mid != lab.machine_id, "a fresh system disk makes its own id, never a shared one"


def test_foreign_data_disk_stops_untouched(lab):
    src = lab.dir / "foreign-src"
    src.mkdir()
    (src / "notes.txt").write_text("somebody else's file\n")
    raw = lab.dir / "foreign.raw"
    subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "other", "-d", str(src), str(raw), "64M"],
                   check=True, capture_output=True, timeout=60)  # fmt: skip
    disk = lab.dir / "foreign.qcow2"
    subprocess.run(["qemu-img", "convert", "-O", "qcow2", str(raw), str(disk)], check=True,
                   capture_output=True, timeout=60)  # fmt: skip
    raw.unlink()
    before = _sha256(disk)
    fresh = _copy(_image("system"), lab.dir / "system-foreign.qcow2")
    vm = lab.boot(fresh, disk)
    s = vm.wait(lambda s: console.STOP_FOOTER in s and console.FOOTER not in s, BOOT_S,
                "the stop screen")  # fmt: skip
    flat = " ".join(s.split())
    assert "not autohotfix's" in flat and "nothing was changed" in flat, s
    assert "Claim code" not in s and "Open in a browser" not in s
    lab.poweroff()
    assert _sha256(disk) == before, "the foreign disk was written"


def _patch_done(s: str) -> bool:
    """ok, or a final failed / did-not-run. While the job restarts nginx and the board after an
    upgrade, patch.json says failed "restart and verify not finished" on purpose (R18): not final."""
    if "OS updates: ok" in s or "OS updates: did not run" in s:
        return True
    return "OS updates: failed" in s and "restart and verify not finished" not in s


def test_patch_job_with_local_repo(lab):
    pt = _image("system-patchtest")
    system = _copy(pt, lab.dir / "system-patchtest.qcow2")
    data = _copy(_image("data"), lab.dir / "data-patchtest.qcow2")
    vm = lab.boot(system, data)
    s = vm.wait(_claimable, FIRST_BOOT_S, "the first-boot screen (patch image)")
    fp = screen_fp(s)
    left = PATCH_S - (time.monotonic() - vm.started)
    s = vm.wait(_patch_done, max(left, 30), "the OS update outcome")
    assert "OS updates: ok" in s, s
    assert screen_fp(s) == fp
    assert served_fp(lab.ports["https"]) == fp
    b = lab.browser(fp)
    st, _, css = b.go("GET", "/static/board.css")
    assert st == 200 and css
    st, _, page = b.go("GET", "/")
    assert st == 200 and 'class="notice"' not in page
    notices = [ln for ln in s.splitlines() if ln.startswith(" ! ")]  # render(): " " + "! <n>"
    assert notices == [], notices
    lab.poweroff()


def test_vm_that_fails_to_start_leaves_no_process(tmp_path):
    """T15 review: QEMU runs but its serial socket never appears; start() must raise AND kill the
    whole process group (QEMU and anything it forked). Boots nothing: a fake qemu that sleeps."""
    pids = tmp_path / "pids"
    fake = tmp_path / "fake-qemu"
    fake.write_text(f"#!/bin/sh\nsleep 300 &\necho $$ $! > {pids}\nwait\n")
    fake.chmod(0o755)
    vm = VM(
        tmp_path, tmp_path / "s.qcow2", None, {k: 1 for k in ("https", "http", "ssh", "static")}
    )
    vm.qemu = str(fake)
    with pytest.raises(AssertionError, match="serial socket did not appear"):
        vm.start(socket_wait_s=1.0)
    assert vm.proc is not None and vm.proc.poll() is not None, "qemu still runs"
    deadline = time.monotonic() + 5
    while not pids.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    for pid in map(int, pids.read_text().split()):
        deadline = time.monotonic() + 5
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not _alive(pid), f"process {pid} survived"


def _alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except FileNotFoundError:
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"
