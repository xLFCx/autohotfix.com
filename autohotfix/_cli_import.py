# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix import` (decision 0053): one login per host installs the appliance's own key.

Exit 0 when every host was imported; 1 when any host failed AFTER its key was installed (the
undo ran, or the line is named for hand removal); 2 when any was refused before a write and
none failed, or on a usage error; 130 on Ctrl-C, after every host whose key may be installed
but is not in the config got its ``host_import_failed`` row and its removal steps. Hosts run one after another. With no config version the
verified hosts are written together as v1 at the end (only when at least one verified); with
one, each host becomes a ``hosts[<id>]`` proposal as soon as it verifies.

The credential (decision 0044) is a bytearray wiped in a ``finally``. Nothing here prints a
value that came from it, and no traceback is ever rendered (a frame's locals could hold it).
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import re
import shutil
import sys
import tempfile
import zoneinfo
from pathlib import Path

from autohotfix.config.addr import canonical
from autohotfix.config.write import config_dir_versions
from autohotfix.importer import Credential, ImportRefused, LoginKey, Password, facts, undo, write
from autohotfix.importer.flow import install_key
from autohotfix.importer.session import LoginSession, pin_host_key
from autohotfix.localrun import LocalRunner, SubprocessRunner
from autohotfix.state.check import check_state
from autohotfix.state.store import Store
from autohotfix.target._ssh_common import _USER_RE
from autohotfix.target.keys import key_file

_FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


def _make_localrunner() -> LocalRunner:
    return SubprocessRunner()


def _make_session(lr: LocalRunner, addr: str, user: str, cred: Credential, kh: Path):
    return LoginSession(lr, addr, user, cred, kh)


def add_parsers(sub, parser_class) -> None:
    p = sub.add_parser("import", help="install the appliance's key on hosts (decision 0053)")
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--config-dir", required=True, type=Path)
    p.add_argument("--keys-dir", required=True, type=Path)
    p.add_argument("--known-hosts", required=True, type=Path)
    p.add_argument("--tz", required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--host-key", action="append", default=[], metavar="ADDR=SHA256:...")
    p.add_argument("--by", default="import")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--password-stdin", action="store_true")
    g.add_argument("--login-key", type=Path)
    p.add_argument("addrs", nargs="+", metavar="ADDR")


def _usage(msg: str) -> None:
    sys.stderr.write(f"autohotfix: {msg}\n")
    raise SystemExit(2)


def _canon(addr: str, what: str) -> str:
    try:
        ipaddress.IPv4Address(addr)
    except ValueError:
        _usage(f"{what}: not an IPv4 address: {addr!r}")
    return canonical(addr)


def _pairs(a: argparse.Namespace) -> list[tuple[str, str]]:
    """(canonical addr, fingerprint) in command-line order; every shape error is a usage error."""
    wanted: dict[str, str] = {}
    for item in a.host_key:
        addr, sep, fp = item.partition("=")
        if not sep or not _FP_RE.fullmatch(fp):
            _usage(f"--host-key must be ADDR=SHA256:<43 base64 chars>, got {addr!r}=...")
        c = _canon(addr, "--host-key")
        if c in wanted:
            _usage(f"--host-key given twice for {c}")
        wanted[c] = fp
    order: list[str] = []
    for addr in a.addrs:
        c = _canon(addr, "ADDR")
        if c in order:
            _usage(f"{c} is listed twice")
        order.append(c)
    for c in order:
        if c not in wanted:
            _usage(f"{c} has no --host-key")
    for c in wanted:
        if c not in order:
            _usage(f"--host-key for {c}, which is not listed")
    return [(c, wanted[c]) for c in order]


def _validate(a: argparse.Namespace) -> list[tuple[str, str]]:
    if not _USER_RE.fullmatch(a.user):
        _usage(f"--user is not a POSIX username: {a.user!r}")
    try:
        zoneinfo.ZoneInfo(a.tz)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        _usage(f"--tz is not a time zone: {a.tz!r}")
    return _pairs(a)


def _credential(a: argparse.Namespace) -> Credential:
    """The bytes/str that stdin and getpass return are immutable copies that cannot be wiped
    (see ``autohotfix.importer``); only the bytearray is."""
    if a.login_key is not None:
        return LoginKey(a.login_key)
    if a.password_stdin:
        raw = bytearray(sys.stdin.buffer.read())
    else:
        raw = bytearray(getpass.getpass("login password: ").encode("utf-8"))
    if raw.endswith(b"\n"):
        del raw[-1:]
        if raw.endswith(b"\r"):
            del raw[-1:]
    if not raw:
        _usage("the password is empty")
    return Password(raw)


def _stuck(a, addr: str, hid: str, sha: str | None, why: str, sure=True) -> ImportRefused:
    """A failure AFTER the key was installed and verified: no undo ran, so say how to undo."""
    msg = f"{why}; " + undo.steps(addr, a.user, hid, sha, a.keys_dir, a.known_hosts, sure)
    return ImportRefused("write", msg, False, after_write=True)


def _undo_ev(a, doc: dict, sha: str) -> dict[str, dict]:
    return {doc["id"]: undo.evidence(doc, sha, a.keys_dir, a.known_hosts)}


def _interrupted(a, store: Store, done: list, cur: dict) -> None:
    """Ctrl-C (Minor 7a): every host whose key was installed but not written to config gets
    its host_import_failed row and the removal steps; nothing is undone automatically."""
    stuck = [(d["addr"], d["id"], sha, True) for d, _g, sha in done]
    if cur.get("hid") is not None and key_file(a.keys_dir, cur["hid"]).exists():
        stuck.append((cur["addr"], cur["hid"], cur.get("sha"), cur.get("sha") is not None))
    for addr, hid, sha, sure in stuck:
        _fail(store, addr, _stuck(a, addr, hid, sha, "interrupted (Ctrl-C)", sure))


def _one(a, lr, store, cred, addr, wanted, batch: list[dict], work: Path, cur: dict):
    """One host through the key step. Returns (doc, facts, key sha256, id); raises
    ImportRefused. Everything the config write could refuse is checked BEFORE the install.
    ``cur`` records the host id and, once installed, the key's fingerprint (for a Ctrl-C)."""
    write.check_addr(store, a.config_dir, addr)
    kh_tmp = work / "known_hosts"
    pin_host_key(lr, store, addr, wanted, kh_tmp)
    pub = hid = None
    try:
        with _make_session(lr, addr, a.user, cred, kh_tmp) as session:
            got = facts.read(session)
            facts.privilege(session, a.user, got.uid)
            hid = write.draw_host_id(store, a.config_dir, [d["id"] for d in batch])
            cur.update(addr=addr, hid=hid)
            doc = write.host_doc(hid, addr, a.user, got, a.tz)
            write.precheck(store, a.config_dir, [*batch, doc], a.by)
            pub = install_key(lr, session, a.keys_dir, hid, got, kh_tmp, a.known_hosts)
            cur["sha"] = pub.sha256
    except ImportRefused:
        raise
    except Exception as e:  # noqa: BLE001 - one line, no traceback (frames may hold secrets)
        if pub is None:
            raise ImportRefused("unexpected", type(e).__name__) from None
        raise _stuck(
            a, addr, hid, pub.sha256, f"closing the session failed ({type(e).__name__})"
        ) from None
    return doc, got, pub.sha256


def _refusal(addr: str, r: ImportRefused) -> None:
    kind = "did not run" if r.did_not_run else "refused"
    sys.stderr.write(f"{addr}: {kind} at step {r.step}: {r.why}\n")


def _fail(store: Store, addr: str, r: ImportRefused) -> None:
    try:
        write.ledger_failed(store, addr, r)
    except Exception as e:  # noqa: BLE001 - the exit code and the line already say it failed
        sys.stderr.write(f"{addr}: ledger row failed: {type(e).__name__}\n")
    _refusal(addr, r)


def _imported(store: Store, doc: dict, got, sha: str) -> None:
    try:
        write.ledger_imported(store, doc, got, sha)
    except Exception as e:  # noqa: BLE001 - the host IS imported; say the row is missing
        sys.stderr.write(
            f"{doc['addr']}: imported, but the ledger row failed ({type(e).__name__})\n"
        )


def _ok_line(doc: dict, result: int | list[int], i: int) -> None:
    where = f"v{result}" if isinstance(result, int) else f"proposal {result[i]}"
    sys.stdout.write(f"{doc['id']} {doc['addr']} imported ({where})\n")


def _run_hosts(a, store, cred, pairs) -> int:
    lr = _make_localrunner()
    a.keys_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    cfg_exists = a.config_dir.is_dir() and bool(config_dir_versions(a.config_dir))
    done: list[tuple[dict, object, str]] = []  # key installed, config write pending
    cur: dict = {}  # the host in progress (Ctrl-C)
    try:
        return _loop(a, lr, store, cred, pairs, cfg_exists, done, cur)
    except KeyboardInterrupt:
        _interrupted(a, store, done, cur)
        raise


def _loop(a, lr, store, cred, pairs, cfg_exists: bool, done: list, cur: dict) -> int:
    refused = failed = 0
    for addr, wanted in pairs:
        cur.clear()
        work = Path(tempfile.mkdtemp(prefix="autohotfix-import-"))  # 0700, one per attempt
        try:
            batch = [d for d, *_ in done]
            doc, got, sha = _one(a, lr, store, cred, addr, wanted, batch, work, cur)
            if cfg_exists:
                try:
                    res = write.commit(store, a.config_dir, [doc], a.by, _undo_ev(a, doc, sha))
                except Exception as e:  # noqa: BLE001
                    raise _stuck(a, addr, doc["id"], sha, _why(e)) from None
                cur.clear()  # written: a proposal, its key is meant to stay
                _imported(store, doc, got, sha)
                _ok_line(doc, res, 0)
            else:
                done.append((doc, got, sha))
                cur.clear()
        except ImportRefused as r:
            failed, refused = failed + r.after_write, refused + 1
            _fail(store, addr, r)
        except Exception as e:  # noqa: BLE001 - one line, no traceback (frames may hold secrets)
            refused += 1
            _fail(store, addr, ImportRefused("unexpected", type(e).__name__))
        finally:
            shutil.rmtree(work, ignore_errors=True)
    if done:
        failed += _write_all(a, store, done, lr)
    return 1 if failed else 2 if refused else 0


def _why(e: Exception) -> str:
    return (
        e.why if isinstance(e, ImportRefused) else f"the config write failed ({type(e).__name__})"
    )


def _write_all(a, store, done, lr) -> int:
    docs = [d for d, *_ in done]
    ev: dict[str, dict] = {}
    for d, _g, sha in done:
        ev |= _undo_ev(a, d, sha)
    try:
        res = write.commit(store, a.config_dir, docs, a.by, ev)
    except Exception as e:  # noqa: BLE001
        written, done[:] = list(done), []  # reported here: not again by a Ctrl-C
        for d, _g, sha in written:
            why = f"the config was not written ({_why(e)})"
            _fail(store, d["addr"], _stuck(a, d["addr"], d["id"], sha, why))
        return len(written)
    written, done[:] = list(done), []
    for i, (d, g, sha) in enumerate(written):
        _imported(store, d, g, sha)
        _ok_line(d, res, i)
    return 0


def run(a: argparse.Namespace) -> int:
    pairs = _validate(a)
    if bad := check_state(a.state):
        sys.stderr.write(f"autohotfix: {bad}\n")
        return 2
    cred: Credential | None = None
    try:
        cred = _credential(a)
        store = Store(a.state)
        try:
            return _run_hosts(a, store, cred, pairs)
        finally:
            store.close()
    except OSError as e:
        sys.stderr.write(f"autohotfix: {type(e).__name__}: {e.strerror}\n")
        return 2
    except KeyboardInterrupt:  # rows and removal steps are already written (Minor 7a)
        sys.stderr.write("autohotfix: interrupted\n")
        return 130
    finally:
        if isinstance(cred, Password):
            cred.wipe()
