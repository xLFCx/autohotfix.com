# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The appliance console: the one screen an outsider sees on the VM console (decision 0078 r7).

No shell, no login: inittab respawns `autohotfix appliance console --tty /dev/tty1` (and ttyS0).
Plain ANSI clear + text, no curses; at most 80x24. It shows the URL, the certificate SHA-256, the
one-time claim code (gone once claimed), the network and the job / OS-update status, and offers
[N] network, [R] reset admin password and [P] power off. Ctrl-C/Z/\\ do nothing, and an
unexpected error is one line on the screen, never a traceback or an exit (R7).

The console owns claim generation (R2): with no admin password and no stored code it runs
`board claim-reset` AS THE BOARD USER (R9, `claim_reset_argv`) and keeps the plaintext only in
CONSOLE_RUN/claim (root 0600, tmpfs), so a respawned console shows the same code.

The board user is LAN-facing (0078 r4 amended 2026-12-05, launch review r9 I1): every file the
console reads that the board can write (job-*.json) is read through `rootio.read_file` relative to
STATUS_DIR's descriptor (no link, no FIFO, no device, at most 64 KiB, never a hang), and every
string drawn that came from a file or a file name is stripped of control characters and capped
(`_clean`); `_screen` strips them again from every line, so nothing raw reaches the terminal.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import select
import signal
import socket
import sys
import termios
import textwrap
import time
from collections.abc import Callable
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

from autohotfix.appliance import datadisk, net, readdress, rootio
from autohotfix.board import auth, tls
from autohotfix.localrun import LocalRunner

CLEAR = "\x1b[H\x1b[2J"
WIDTH = 80
MAX_LINES = 24
MAX_NOTICES = 6
CLAIM_NAME = "claim"
STOP_NAME = "stop.txt"
WARN_NAME = "warn.txt"
CLAIM_LOCK = "claim.lock"
NET_LOCK = "net.lock"
LOCK_WAIT_S = 90.0
EOF_SLEEP_S = 2.0
SETTING_UP = "setting up the data disk; the claim code appears when it is ready"
NET_BUSY = "another console is changing the network"
CLAIM_RETRY_S = 30.0
AUTO_MENU_S = 60.0
FOOTER = "[N] network settings    [R] reset admin password    [P] power off"
STOP_FOOTER = "[P] power off"
LOCK_BLOCKED = "OS update blocked {n} nights in a row: an engine pass held the lock"
LOCK_BLOCKED_MIN = 2  # ruling R6: warn from the second night in a row
REBOOT_NOTICE = "reboot needed for a kernel update: [P] power off, then start the VM"
RESET_PROMPT = "Reset the admin password? This logs out everyone. [y/N]"
POWER_PROMPT = "Power off? [y/N]"
_CODE_RE = re.compile(r"[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}")
_JOB_ORDER = ("sample", "notify", "run")
MAX_JOB_FILES = 16  # job names looked at, the three known ones included
TEXT_CAP = 160  # a reason, a time, a stop or warn line from a file
NAME_CAP = 40  # a job name from a file name
_ESC = "\x1b"
_ENTER = ("\r", "\n")
_ERASE = ("\x7f", "\x08")


CLAIM_RESET_WAIT_S = 10.0  # ruling R7: the console never waits longer for claim-reset
CLAIM_RESET_SLOW = "claim reset did not finish"
NOT_READY_MSG = "Network saved; setup finishes after a restart ([P], then start the VM)."


@dataclass(frozen=True)
class Status:
    version: str
    url: str | None
    fingerprint: str | None
    claim: str | None
    net_mode: str
    iface: str
    addresses: tuple[str, ...]
    stop: str | None
    notices: tuple[str, ...]
    jobs: str = "Jobs: not run yet"
    os_updates: str = "OS updates: not run yet"


def claim_reset_argv(L) -> list[str]:
    """`board claim-reset` as the board user (R9: board-claim must be owned by it). su-exec takes
    argv as-is, so nothing is quoted through a shell; the image installs it."""
    return [
        "su-exec",
        readdress.BOARD_USER,
        "autohotfix",
        "board",
        "claim-reset",
        "--secrets-dir",
        str(L.SECRETS),
    ]


# ---------------------------------------------------------------- reading state


def _clean(text, cap: int = TEXT_CAP) -> str:
    """One printable line, at most `cap` long: what may be drawn of anything read from a file."""
    return rootio.printable(text, cap)


def _first_line_of(path: Path) -> str | None:
    """The first line of a root file in CONSOLE_RUN (bounded, no link, never blocking)."""
    try:
        b = rootio.read_file(path)
    except rootio.Unreadable:
        return f"{path.name} unreadable"
    if b is None:
        return None
    lines = b.decode(errors="replace").splitlines()
    line = _clean(lines[0]) if lines else ""
    return line or None


def _parse_status(b: bytes | None) -> dict | None | str:
    if b is None:
        return None
    try:
        doc = json.loads(b.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return "bad"
    if not isinstance(doc, dict) or not isinstance(doc.get("outcome"), str):
        return "bad"
    return doc


def _read_status_doc(path, dir_fd: int | None = None) -> dict | None | str:
    """The parsed doc, None when missing, or the string "bad" when unreadable or malformed (a
    link, a FIFO, a device, over 64 KiB). Relative to `dir_fd` when given."""
    try:
        b = rootio.read_file(path, dir_fd=dir_fd)
    except rootio.Unreadable:
        return "bad"
    return _parse_status(b)


def _at(doc: dict) -> str:
    at = doc.get("at")
    return _clean(at, 40) if isinstance(at, str) and at.strip() else "(time unknown)"


def _reason(doc: dict) -> str:
    r = doc.get("reason")
    if isinstance(r, str) and r.strip():
        return _clean(r)
    rc = doc.get("rc")
    return f"exit {rc}" if isinstance(rc, int) else "no reason recorded"


def _job_names(sd: int) -> list[str]:
    """The known jobs, then other `job-<name>.json` entries of STATUS_DIR's descriptor `sd`, at
    most MAX_JOB_FILES in all (the board can make any number of files there)."""
    names = list(_JOB_ORDER)
    extra: list[str] = []
    with suppress(OSError), os.scandir(sd) as it:
        for e in it:
            n = e.name
            if n.startswith("job-") and n.endswith(".json") and len(n) > len("job-.json"):
                j = n[len("job-") : -len(".json")]
                if j not in names and j not in extra:
                    extra.append(j)
                if len(extra) >= 4 * MAX_JOB_FILES:
                    break
    return (names + sorted(extra))[:MAX_JOB_FILES]


def _open_status_dir(L) -> int | None:
    """STATUS_DIR (the board's) opened O_DIRECTORY|O_NOFOLLOW relative to DATA (root's), on
    DATA's device and owned by the board or root; None when missing or anything else."""
    try:
        owners = (os.geteuid(), rootio.uid_of(readdress.BOARD_USER))
        data = rootio.open_dir(Path(L.DATA), owners=(os.geteuid(),))
    except (LookupError, OSError, rootio.Unsafe):
        return None
    try:
        return rootio.open_dir_or_none(
            Path(L.STATUS_DIR).name, dir_fd=data, dev=os.fstat(data).st_dev, owners=owners
        )
    except (OSError, rootio.Unsafe):
        return None
    finally:
        os.close(data)


def jobs_line(L) -> tuple[str, tuple[str, ...]]:
    """The `Jobs:` line from STATUS_DIR/job-*.json, plus notices (failures, unreadable files)."""
    sd = _open_status_dir(L)
    if sd is None:
        return "Jobs: not run yet", ()
    docs: list[tuple[str, dict]] = []
    notices: list[str] = []
    try:
        for n in _job_names(sd):
            doc = _read_status_doc(f"job-{n}.json", dir_fd=sd)
            if doc is None:
                continue
            if doc == "bad":
                notices.append(f"job-{_clean(n, NAME_CAP)}.json unreadable")
                continue
            docs.append((_clean(n, NAME_CAP), doc))
    finally:
        os.close(sd)
    bad = [(n, d) for n, d in docs if d["outcome"] in ("failed", "did_not_run")]
    for n, d in bad:
        word = "failed" if d["outcome"] == "failed" else "did not run"
        notices.append(f"{n} job {word}: {_reason(d)}")
    if bad:
        n, d = bad[0]
        word = "failed" if d["outcome"] == "failed" else "did not run"
        return f"Jobs: {n} {word} {_at(d)}", tuple(notices)
    ok = [d for _, d in docs if d["outcome"] in ("passed", "ok")]
    if ok:
        return f"Jobs: ok {max(_at(d) for d in ok)}", tuple(notices)
    if any(d["outcome"] == "waiting" for _, d in docs):
        return "Jobs: waiting for setup", tuple(notices)
    return "Jobs: not run yet", tuple(notices)


# One line, cut to the 80 drawn columns by `_screen` (M7): the hosts refuse this appliance's key
# because its address changed since they were imported (launch review B3).
CUT_OFF = "address changed; re-key on board Setup: {ids}"
CUT_OFF_UNKNOWN = "cannot tell whether imported hosts accept this key"
MAX_IDS = 3
# an imported host's id (importer.keys.IMPORT_ID_RE, kept equal by a test; the console imports no
# importer code): anything else in `cut_off` is "cannot tell", never drawn (fix round 1, M1)
IMPORT_ID_RE = re.compile(r"\Ah_[0-9a-f]{8}\Z")


def access_line(L) -> str | None:
    """One warning when the notify job found imported hosts cut off by an address change
    (launch review B3): the `cut_off` field of STATUS_DIR/job-notify.json, read through
    `rootio` like the Jobs line. The console never opens the board's state DB: only the board
    user's job knows which host was imported or re-keyed from which address."""
    sd = _open_status_dir(L)
    if sd is None:
        return None
    try:
        doc = _read_status_doc("job-notify.json", dir_fd=sd)
    finally:
        os.close(sd)
    if not isinstance(doc, dict) or "cut_off" not in doc:
        return None
    ids = doc["cut_off"]
    if not isinstance(ids, list) or not all(isinstance(i, str) and IMPORT_ID_RE.fullmatch(i)
                                            for i in ids):  # fmt: skip
        return CUT_OFF_UNKNOWN
    if not ids:
        return None
    shown = [_clean(i, NAME_CAP) for i in ids[:MAX_IDS]]
    more = f" +{len(ids) - MAX_IDS}" if len(ids) > MAX_IDS else ""
    return CUT_OFF.format(ids=", ".join(shown) + more)


def os_line(L) -> tuple[str, tuple[str, ...]]:
    """The `OS updates:` line from ROOT_STATUS/patch.json (root's; the board cannot write it),
    plus notices."""
    doc = _read_status_doc(Path(L.PATCH_STATUS))
    if doc is None:
        return "OS updates: not run yet", ()
    if doc == "bad":
        return "OS updates: not run yet", ("patch.json unreadable",)
    notices: list[str] = []
    outcome = doc["outcome"]
    if outcome in ("passed", "ok"):  # R16: the vocabulary is `passed`; shown as ok
        line = f"OS updates: ok {_at(doc)}"
    elif outcome == "failed":
        line = f"OS updates: failed {_at(doc)}"
        notices.append(f"OS update failed: {_reason(doc)}")
        la = doc.get("last_attempt")
        if isinstance(la, dict) and la.get("outcome") == "did_not_run":
            notices.append(f"OS update did not run later ({_at(la)}): {_reason(la)}")
    elif outcome == "did_not_run":
        line = f"OS updates: did not run {_at(doc)}"
        notices.append(f"OS update did not run: {_reason(doc)}")
    else:
        line = "OS updates: not run yet"
        notices.append("patch.json unreadable")
    if doc.get("reboot_needed") is True:
        notices.append(REBOOT_NOTICE)
    n = doc.get("lock_blocked_nights")
    if isinstance(n, int) and not isinstance(n, bool) and n >= LOCK_BLOCKED_MIN:
        notices.insert(0, LOCK_BLOCKED.format(n=str(n) if n < 1000 else "999+"))
    return line, tuple(notices)


def _write_private(path: Path, text: str) -> None:
    d = path.parent
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    tmp = d / f".{path.name}.tmp{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with suppress(OSError):
            tmp.unlink()
        raise


class _Busy(Exception):
    """The lock is held by the other console."""


@contextmanager
def _console_lock(L, name: str, wait_s: float):
    """flock on CONSOLE_RUN/<name>: tty1 and ttyS0 run one console each (inittab), and they must
    not make two claim codes or apply two network changes at once. _Busy after `wait_s`."""
    d = Path(L.CONSOLE_RUN)
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    fd = os.open(d / name, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + wait_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise _Busy from None
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)


def _stored_code(L) -> str | None:
    try:
        b = rootio.read_file(Path(L.CONSOLE_RUN) / CLAIM_NAME, cap=256)
        text = (b or b"").decode("ascii").strip()
    except (rootio.Unreadable, UnicodeDecodeError):
        return None
    return text if _CODE_RE.fullmatch(text) else None


def new_claim(L, lr: LocalRunner) -> str:
    """Run `board claim-reset` as the board user; store the printed code (root 0600). Returns the
    code; raises ClaimProblem with one line otherwise. Callers hold the claim lock.

    T10: the stored code is forgotten BEFORE claim-reset runs, so a reset or a store that fails
    afterwards never leaves the old (now invalid) code on the screen. If it cannot be forgotten,
    nothing is reset (the old code stays valid)."""
    try:
        (Path(L.CONSOLE_RUN) / CLAIM_NAME).unlink(missing_ok=True)
    except OSError as e:
        raise ClaimProblem(f"cannot remove the old claim code: {e.strerror}") from None
    # R7: the runner SIGKILLs the child after the wait (a stopped child too), so the console loop
    # is never held longer than this
    r = lr.run(claim_reset_argv(L), timeout=CLAIM_RESET_WAIT_S)
    if r.timed_out:
        raise ClaimProblem(CLAIM_RESET_SLOW)
    out = r.stdout.decode(errors="replace").strip()
    m = re.fullmatch(r"claim (" + _CODE_RE.pattern + ")", out)
    if r.rc != 0 or r.timed_out or not m:
        err = r.stderr.decode(errors="replace").strip().splitlines()
        why = _clean(err[0]) if err else f"exit {r.rc}"
        raise ClaimProblem(why)
    code = m.group(1)
    try:
        _write_private(Path(L.CONSOLE_RUN) / CLAIM_NAME, code + "\n")
    except OSError as e:
        raise ClaimProblem(f"cannot store the claim code: {e.strerror}") from None
    return code


class ClaimProblem(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _set_up(L) -> bool:
    """First boot finished: it writes the marker last (R2), after the secrets dir exists."""
    return datadisk.marker_ok(Path(L.MARKER)) and Path(L.SECRETS).is_dir()


def _claim(L, lr, memo: dict, now: Callable[[], float]) -> tuple[str | None, str | None]:
    """(code or None, notice or None)."""
    secrets = Path(L.SECRETS)
    if (secrets / auth.PASSWORD_FILE).exists():
        with suppress(OSError):
            (Path(L.CONSOLE_RUN) / CLAIM_NAME).unlink()  # spent: claimed in the browser
        return None, None
    if not _set_up(L):
        return None, SETTING_UP
    code = _stored_code(L)
    if code:
        return code, None
    last = memo.get("claim_failed_at")
    if last is not None and now() - last < CLAIM_RETRY_S:
        return None, memo.get("claim_notice")
    try:
        with _console_lock(L, CLAIM_LOCK, LOCK_WAIT_S):
            code = _stored_code(L)  # the other console may have made it while we waited
            if code:
                return code, None
            code = new_claim(L, lr)
    except _Busy:
        return None, "the other console is making the claim code"
    except ClaimProblem as e:
        memo["claim_failed_at"] = now()
        memo["claim_notice"] = f"no claim code yet: {e.reason}"
        return None, memo["claim_notice"]
    memo.pop("claim_failed_at", None)
    return code, None


def gather(
    L,
    lr: LocalRunner,
    *,
    hostname: str | None = None,
    etc: Path = Path("/etc"),
    memo: dict | None = None,
    now: Callable[[], float] = time.monotonic,
) -> Status:
    from autohotfix import __version__

    memo = {} if memo is None else memo
    run_dir = Path(L.CONSOLE_RUN)
    stop = _first_line_of(run_dir / STOP_NAME)
    cur = net.current(lr, etc)
    v4, v6 = list(cur["v4"]), list(cur["v6"])
    host = hostname if hostname is not None else socket.gethostname()
    if v4:
        url = f"https://{v4[0]}/"
    elif v6:
        url = f"https://[{v6[0]}]/"
    else:
        url = f"https://{host}/"
    notices: list[str] = []
    fingerprint = claim = None
    if stop is None:
        warn = _first_line_of(run_dir / WARN_NAME)
        if warn:
            notices.append(warn)
        try:
            fingerprint = tls.read_cert(Path(L.TLS_DIR), strict=True).fingerprint
        except tls.CertProblem:
            fingerprint = None
        except OSError:
            fingerprint = None
        claim, note = _claim(L, lr, memo, now)
        if note:
            notices.append(note)
    jobs, jn = jobs_line(L)
    osl, on = os_line(L)
    if stop is None:
        cut = access_line(L)  # first, so the notice cap never hides it
        notices = ([cut] if cut else []) + notices + list(on) + list(jn)
    return Status(
        version=__version__,
        url=None if stop else url,
        fingerprint=fingerprint,
        claim=claim,
        net_mode=cur["mode"],
        iface=cur["iface"],
        addresses=tuple(v4 + v6),
        stop=stop,
        notices=tuple(notices),
        jobs=jobs,
        os_updates=osl,
    )


# ---------------------------------------------------------------- drawing


def _fit(line: str, width: int) -> str:
    return line if len(line) <= width else line[: width - 3] + "..."


def _fp_lines(fp: str, room: int) -> list[str]:
    hexes = fp.removeprefix("SHA256:")
    pairs = hexes.split(":")
    per = max(1, min(16, (room + 1) // 3))  # two even rows of 16 at 80 columns
    return [":".join(pairs[i : i + per]) for i in range(0, len(pairs), per)]


def _net_line(s: Status) -> str:
    mode = "DHCP" if s.net_mode == "dhcp" else "static"
    addrs = ", ".join(s.addresses) if s.addresses else "no address yet"
    return f"Network: {mode} ({s.iface})  {addrs}"


def _screen(lines: list[str], width: int) -> str:
    """The last line of defence: only printable ASCII reaches the terminal, so every character
    is one column and `_fit` caps what is drawn, not just what is counted."""
    out = [_fit(" " + rootio.ascii_only(x) if x else "", width) for x in lines][:MAX_LINES]
    return CLEAR + "\r\n".join(out) + "\r\n"


def render(s: Status, width: int = WIDTH, message: str | None = None) -> str:
    lines = [f"autohotfix {s.version} - appliance", ""]
    if s.stop:
        lines += textwrap.wrap(s.stop, width - 2) or [""]
        lines += ["", _net_line(s)]
        if message:
            lines += ["", message]
        lines += ["", STOP_FOOTER]
        return _screen(lines, width)
    label = 21  # "Certificate SHA-256: "
    lines.append(f"{'Open in a browser:':<{label}}{s.url or '(no address yet)'}")
    if s.fingerprint:
        fp = _fp_lines(s.fingerprint, width - 1 - label)
        lines.append(f"{'Certificate SHA-256:':<{label}}{fp[0]}")
        lines += [" " * label + x for x in fp[1:]]
    else:
        lines.append(f"{'Certificate SHA-256:':<{label}}not available yet")
    if s.claim:
        lines.append(f"{'Claim code:':<{label}}{s.claim}   (one use; gone once claimed)")
    lines += ["", _net_line(s), s.jobs, s.os_updates]
    notices = list(s.notices)
    if notices:
        if len(notices) > MAX_NOTICES:
            notices = notices[: MAX_NOTICES - 1] + [f"(and {len(notices) - MAX_NOTICES + 1} more)"]
        lines += [""] + [f"! {n}" for n in notices]
    if message:
        lines += ["", message]
    lines += ["", FOOTER]
    return _screen(lines, width)


def _render_menu(s: Status, body: list[str], width: int = WIDTH) -> str:
    mode = "DHCP" if s.net_mode == "dhcp" else "static"
    lines = [f"autohotfix {s.version} - appliance", ""]
    lines += [f"Network settings  (now: {mode}, {s.iface})"]
    lines += [f"Addresses: {', '.join(s.addresses) if s.addresses else 'no address yet'}"]
    lines += ["Open in a browser: " + (s.url or "(no address yet)"), ""]
    lines += body
    return _screen(lines, width)


def setup_signals() -> None:
    """Ctrl-C, Ctrl-Z and Ctrl-\\ do nothing (0078 r7); a serial hang-up is not a signal death."""
    for sig in (signal.SIGINT, signal.SIGTSTP, signal.SIGQUIT, signal.SIGHUP):
        signal.signal(sig, signal.SIG_IGN)


# ---------------------------------------------------------------- the loop


class _EOF(Exception):
    """The terminal went away; inittab respawns the console."""


class _Back(Exception):
    """Esc: leave the menu, apply nothing."""


class Console:
    def __init__(self, fd, L, lr, clock, gather_fn, apply_fn, readdress_fn, hostname, etc, poll_s):
        self.fd = fd
        self.L = L
        self.lr = lr
        self.clock = clock
        self.gather_fn = gather_fn
        self.apply_fn = apply_fn
        self.readdress_fn = readdress_fn
        self.hostname = hostname
        self.etc = etc
        self.poll_s = poll_s
        self.memo: dict = {}
        self.status: Status | None = None
        self.message: str | None = None

    # -- io

    def write(self, text: str) -> None:
        data = text.encode("utf-8", errors="replace")
        while data:
            try:
                n = os.write(self.fd, data)
            except OSError:
                raise _EOF from None
            data = data[n:]

    def _drain(self) -> None:
        """Swallow the rest of an escape sequence (arrow keys send Esc [ A)."""
        while True:
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if not r:
                return
            try:
                if not os.read(self.fd, 64):
                    raise _EOF
            except OSError:
                raise _EOF from None

    def refresh(self) -> bool:
        """Re-gather; True when the status changed. An error is shown, never raised."""
        try:
            new = self.gather_fn(
                self.L, self.lr, hostname=self.hostname, etc=self.etc, memo=self.memo
            )
        except Exception as e:  # noqa: BLE001 - the console must never drop out
            self.message = f"console error: {type(e).__name__}: {_clean(e)}"
            return True
        if new != self.status:
            self.status = new
            return True
        return False

    def key(self, draw: Callable[[], str], wake: Callable[[], bool] | None = None) -> str:
        """Draw, then wait for one key; redraw whenever the gathered status changes. Returns "\\0"
        when `wake()` turns true between keys."""
        self.write(draw())
        while True:
            r, _, _ = select.select([self.fd], [], [], self.poll_s)
            if r:
                try:
                    data = os.read(self.fd, 1)
                except OSError:
                    raise _EOF from None
                if not data:
                    raise _EOF
                ch = data.decode("latin-1")
                if ch == _ESC:
                    self._drain()
                return ch
            if self.refresh():
                self.write(draw())
            if wake is not None and wake():
                return "\0"

    # -- screens

    def main_screen(self) -> str:
        s = self.status
        if s is None:
            return _screen([self.message or "starting...", "", FOOTER], WIDTH)
        return render(s, message=self.message)

    def run(self) -> None:
        self.refresh()
        start = self.clock.monotonic()
        auto = [False]

        def no_lease_yet() -> bool:
            s = self.status
            if auto[0] or s is None or s.stop or _has_v4(s):
                return False
            return self.clock.monotonic() - start >= AUTO_MENU_S

        while True:
            try:
                ch = self.key(self.main_screen, wake=no_lease_yet).lower()
                stopped = self.status is not None and bool(self.status.stop)
                if ch == "\0":
                    auto[0] = True  # opens by itself once (0078 r6)
                    self.network_menu()
                    continue
                self.message = None
                if ch == "n" and not stopped:
                    self.network_menu()
                elif ch == "r" and not stopped:
                    self.reset_flow()
                elif ch == "p":
                    self.power_flow()
            except _EOF:
                return
            except Exception as e:  # noqa: BLE001 - never a traceback, never an exit
                self.message = f"console error: {type(e).__name__}: {_clean(e)}"
                time.sleep(self.poll_s)

    def _cur(self) -> Status:
        if self.status is None:
            self.refresh()
        if self.status is None:
            raise RuntimeError("no status yet")
        return self.status

    def network_menu(self) -> None:
        body = ["[D] DHCP    [S] static IPv4    [Esc] back"]
        while True:
            ch = self.key(lambda: _render_menu(self._cur(), body)).lower()
            if ch == _ESC:
                return
            if ch == "d":
                self._apply("dhcp")
                return
            if ch == "s":
                try:
                    mode = self._ask_static()
                except _Back:
                    return
                self._apply(mode)
                return

    def _ask_static(self) -> net.Static:
        answers = ["", "", ""]
        error: str | None = None
        while True:
            prompts = [
                ("Address/prefix (e.g. 192.0.2.50/24): ", 0),
                ("Gateway: ", 1),
                ("DNS (one or two, space separated): ", 2),
            ]
            for prompt, i in prompts:
                answers[i] = self._line(prompt, answers[i], error, answers[:i], prompts[:i])
                error = None
            try:
                return _parse_static(*answers)
            except net.NetProblem as e:
                error = e.reason

    def _line(self, prompt: str, default: str, error, done: list[str], done_prompts) -> str:
        buf = default

        def draw() -> str:
            body = []
            if error:
                body += [f"! {error}", ""]
            body += [f"{p}{a}" for (p, _), a in zip(done_prompts, done, strict=True)]
            body += [f"{prompt}{buf}", "", "[Enter] next    [Esc] back"]
            return _render_menu(self._cur(), body)

        while True:
            ch = self.key(draw)
            if ch == _ESC:
                raise _Back
            if ch in _ENTER:
                return buf.strip()
            if ch in _ERASE:
                buf = buf[:-1]
            elif ch == "\x15":  # Ctrl-U
                buf = ""
            elif ch.isprintable() and len(buf) < 60:
                buf += ch

    def _apply(self, mode) -> None:
        try:
            with _console_lock(self.L, NET_LOCK, 0.0):
                self._apply_locked(mode)
        except _Busy:
            self.message = NET_BUSY

    def _apply_locked(self, mode) -> None:
        self.write(_render_menu(self._cur(), ["Applying the network settings..."]))
        try:
            self.apply_fn(mode, self.lr, etc=self.etc)
        except net.NetProblem as e:
            self.message = f"Network not changed: {e.reason}"
            return
        try:
            outcome = self.readdress_fn(self.L, self.lr, self.hostname)
        except readdress.ReaddressProblem as e:
            self.message = f"Network applied, but the certificate not updated: {_clean(e)}"
            return
        self.message = {
            "unchanged": "Network applied; certificate unchanged",
            "issued": "Network applied; new certificate issued",
            "repaired": "Network applied; web server settings repaired",
            readdress.NOT_READY: NOT_READY_MSG,
        }.get(outcome, f"Network applied; {outcome}")
        self.refresh()

    def _confirm(self, prompt: str) -> bool:
        ch = self.key(lambda: render(self._cur(), message=prompt))
        return ch in ("y", "Y")

    def reset_flow(self) -> None:
        if not self._confirm(RESET_PROMPT):
            return
        if not _set_up(self.L):
            self.message = SETTING_UP
            return
        try:
            with _console_lock(self.L, CLAIM_LOCK, LOCK_WAIT_S):
                new_claim(self.L, self.lr)
        except _Busy:
            self.message = "reset failed: the other console is making the claim code"
            return
        except ClaimProblem as e:
            self.message = f"reset failed: {e.reason}"
            return
        self.memo.pop("claim_failed_at", None)
        self.message = "Admin password removed; use the new claim code in the browser"
        self.refresh()

    def power_flow(self) -> None:
        if not self._confirm(POWER_PROMPT):
            return
        self.write(render(self._cur(), message="Powering off..."))
        r = self.lr.run(["poweroff"], timeout=30.0)
        if r.rc != 0 or r.timed_out:
            err = r.stderr.decode(errors="replace").strip().splitlines()
            self.message = f"power off failed: {_clean(err[0]) if err else f'exit {r.rc}'}"
        else:
            self.message = "Powering off..."


def _has_v4(s: Status) -> bool:
    return any(":" not in a for a in s.addresses)


def _parse_static(addr_prefix: str, gateway: str, dns: str) -> net.Static:
    addr, sep, prefix = addr_prefix.partition("/")
    if not sep or not prefix.strip().isdigit():
        raise net.NetProblem("write the address as a.b.c.d/prefix")
    return net.check_static(addr.strip(), int(prefix), gateway, dns.replace(",", " ").split())


def _set_mode(fd: int):
    """Key-at-a-time, no echo, no signal keys; output post-processing kept. Returns the old mode."""
    try:
        old = termios.tcgetattr(fd)
    except termios.error:
        return None
    new = termios.tcgetattr(fd)
    new[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG | termios.IEXTEN)
    new[6][termios.VMIN] = 1
    new[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, new)
    return old


def loop(
    tty: int,
    L,
    lr: LocalRunner,
    clock=time,
    *,
    gather_fn: Callable[..., Status] = gather,
    apply_fn: Callable[..., None] = net.apply,
    readdress_fn: Callable[..., str] = readdress.run,
    hostname: str | None = None,
    etc: Path = Path("/etc"),
    poll_s: float = 2.0,
    eof_sleep_s: float = EOF_SLEEP_S,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> None:
    """Run the console on the open terminal fd `tty` until the terminal goes away; then wait
    `eof_sleep_s` so a hung-up serial line cannot respawn in a tight loop."""
    old = _set_mode(tty)
    try:
        Console(
            tty,
            L,
            lr,
            clock,
            gather_fn,
            apply_fn,
            readdress_fn,
            hostname if hostname is not None else socket.gethostname(),
            etc,
            poll_s,
        ).run()
        sleep_fn(eof_sleep_s)
    finally:
        if old is not None:
            with suppress(termios.error, OSError):
                termios.tcsetattr(tty, termios.TCSANOW, old)


def main(tty: str, L, lr: LocalRunner) -> int:
    setup_signals()
    try:
        fd = os.open(tty, os.O_RDWR | os.O_NOCTTY)
    except OSError as e:
        sys.stderr.write(f"console: cannot open {tty}: {e.strerror}\n")
        time.sleep(5)  # inittab respawns; do not spin
        return 2
    try:
        loop(fd, L, lr)
    finally:
        with suppress(OSError):
            os.close(fd)
    return 0
