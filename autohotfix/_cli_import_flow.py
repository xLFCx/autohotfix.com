# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The per-host flow of `autohotfix import` (decision 0053), split out of ``_cli_import``.

No behaviour of its own: ``_cli_import`` supplies the session factory so that tests (and the
one place that builds a real session) stay patchable there.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

from autohotfix.importer import ImportRefused, facts, undo, write
from autohotfix.importer.flow import install_key
from autohotfix.importer.session import pin_host_key
from autohotfix.state.store import Store
from autohotfix.target.keys import key_file


def _stuck(a, addr: str, hid: str, sha: str | None, why: str, sure=True) -> ImportRefused:
    """A failure AFTER the key was installed and verified: no undo ran, so say how to undo."""
    msg = f"{why}; " + undo.steps(addr, a.user, hid, sha, a.keys_dir, a.known_hosts, sure)
    return ImportRefused("write", msg, False, after_write=True)


def _undo_ev(a, doc: dict, sha: str) -> dict[str, dict]:
    return {doc["id"]: undo.evidence(doc, sha, a.keys_dir, a.known_hosts)}


def interrupted(a, store: Store, done: list, cur: dict) -> None:
    """Ctrl-C (Minor 7a): every host whose key was installed but not written to config gets
    its host_import_failed row and the removal steps; nothing is undone automatically."""
    stuck = [(d["addr"], d["id"], sha, True) for d, _g, sha in done]
    if cur.get("hid") is not None and key_file(a.keys_dir, cur["hid"]).exists():
        stuck.append((cur["addr"], cur["hid"], cur.get("sha"), cur.get("sha") is not None))
    for addr, hid, sha, sure in stuck:
        _fail(store, addr, _stuck(a, addr, hid, sha, "interrupted (Ctrl-C)", sure))


def one(a, lr, store, cred, addr, wanted, batch: list[dict], work: Path, cur: dict, make_session):
    """One host through the key step. Returns (doc, facts, key sha256, id); raises
    ImportRefused. Everything the config write could refuse is checked BEFORE the install.
    ``cur`` records the host id and, once installed, the key's fingerprint (for a Ctrl-C)."""
    write.check_addr(store, a.config_dir, addr)
    kh_tmp = work / "known_hosts"
    pin_host_key(lr, store, addr, wanted, kh_tmp)
    pub = hid = None
    try:
        with make_session(lr, addr, a.user, cred, kh_tmp) as session:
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


def loop(a, lr, store, cred, pairs, cfg_exists: bool, done: list, cur: dict, make_session) -> int:
    refused = failed = 0
    for addr, wanted in pairs:
        cur.clear()
        work = Path(tempfile.mkdtemp(prefix="autohotfix-import-"))  # 0700, one per attempt
        try:
            batch = [d for d, *_ in done]
            doc, got, sha = one(a, lr, store, cred, addr, wanted, batch, work, cur, make_session)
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
        failed += write_all(a, store, done, lr)
    return 1 if failed else 2 if refused else 0


def _why(e: Exception) -> str:
    return (
        e.why if isinstance(e, ImportRefused) else f"the config write failed ({type(e).__name__})"
    )


def write_all(a, store, done, lr) -> int:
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
