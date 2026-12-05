# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The import's per-host loop, shared by `autohotfix import` and the board (decision 0073 r8).

``run_batch`` takes the hosts one after another and returns one ``HostOutcome`` per pair, in
order. Every line the CLI prints goes through a ``Sink``; the CLI's sink writes exactly what
it wrote before. ``BatchArgs.extra`` (the board's ``by``/``reason``/``via``, decision 0073 r9)
is merged into both ledger payloads and the proposal evidence; ``None`` leaves them as they
were.

``stop`` and ``expired`` are checked before each host, ``stop`` first (decision 0073 r7, r10).
A host not started gets no ledger row. On ``stop`` the hosts verified but not yet written (no
config version) get ``host_import_failed`` with the removal steps, as on a Ctrl-C, and nothing
is written. ``stop`` is also checked once after the loop, before the v1 write, so a stop
during the last host writes no v1 either. On ``expired`` the verified hosts are still written as v1. A ``KeyboardInterrupt``
reports the installed-but-unwritten hosts and propagates.
"""

from __future__ import annotations

import dataclasses
import shutil
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from autohotfix.config.write import config_dir_versions
from autohotfix.importer import ImportRefused, access, facts, undo, write
from autohotfix.importer.flow import install_key
from autohotfix.importer.session import pin_host_key
from autohotfix.state.store import Store
from autohotfix.target.keys import key_file

Kind = Literal["imported", "refused", "did_not_run", "failed", "not_started"]

CTRL_C = "interrupted (Ctrl-C)"
STOPPED = "stopped before the config was written"
EXTRA_KEYS = frozenset({"by", "reason", "via"})


@dataclass(frozen=True)
class BatchArgs:
    config_dir: Path
    keys_dir: Path
    known_hosts: Path
    tz: str
    user: str
    by: str
    extra: dict[str, str] | None = None

    def __post_init__(self) -> None:
        """``extra`` is merged last into rows and evidence: only these keys, so it can never
        override a base key (``undo.from_proposal`` reads addr/user/keys_dir from evidence)."""
        if self.extra is None:
            return
        for k, v in self.extra.items():
            if k not in EXTRA_KEYS:
                raise ValueError(f"extra key not allowed: {k!r}")
            if not isinstance(v, str):
                raise ValueError(f"extra value for {k!r} is not a string")  # noqa: TRY004 - one error type for callers


@dataclass(frozen=True)
class HostOutcome:
    addr: str
    kind: Kind
    host_id: str | None = None
    step: str | None = None
    why: str | None = None


class Sink(Protocol):
    def refused(self, addr: str, r: ImportRefused) -> None: ...
    def imported(self, doc: dict, where: str) -> None: ...
    def note(self, line: str) -> None: ...


def _stuck(a, addr: str, hid: str, sha: str | None, why: str, sure=True) -> ImportRefused:
    """A failure AFTER the key was installed and verified: no undo ran, so say how to undo."""
    msg = f"{why}; " + undo.steps(addr, a.user, hid, sha, a.keys_dir, a.known_hosts, sure)
    return ImportRefused("write", msg, False, after_write=True)


def _undo_ev(a, doc: dict, sha: str) -> dict[str, dict]:
    return {doc["id"]: undo.evidence(doc, sha, a.keys_dir, a.known_hosts)}


def _kind(r: ImportRefused) -> Kind:
    return "failed" if r.after_write else "did_not_run" if r.did_not_run else "refused"


def _fail(a, store: Store, sink: Sink, addr: str, r: ImportRefused, hid=None) -> HostOutcome:
    try:
        write.ledger_failed(store, addr, r, a.extra)
    except Exception as e:  # noqa: BLE001 - the outcome and the line already say it failed
        sink.note(f"{addr}: ledger row failed: {type(e).__name__}")
    sink.refused(addr, r)
    return HostOutcome(addr, _kind(r), hid if r.after_write else None, r.step, r.why)


def _imported(a, store: Store, sink: Sink, doc: dict, got, sha: str, where: str) -> HostOutcome:
    try:
        write.ledger_imported(store, doc, got, sha, a.extra)
    except Exception as e:  # noqa: BLE001 - the host IS imported; say the row is missing
        sink.note(f"{doc['addr']}: imported, but the ledger row failed ({type(e).__name__})")
    sink.imported(doc, where)
    return HostOutcome(doc["addr"], "imported", doc["id"])


def _where(result: int | list[int], i: int) -> str:
    return f"v{result}" if isinstance(result, int) else f"proposal {result[i]}"


def _why(e: Exception) -> str:
    return (
        e.why if isinstance(e, ImportRefused) else f"the config write failed ({type(e).__name__})"
    )


def interrupted(a, store: Store, done: list, cur: dict, sink: Sink, why=CTRL_C) -> list:
    """Ctrl-C or stop (Minor 7a, decision 0073 r10): every host whose key was installed but
    not written to config gets its host_import_failed row and the removal steps; nothing is
    undone automatically. Returns their outcomes."""
    stuck = [(d["addr"], d["id"], sha, True) for d, _g, sha in done]
    if cur.get("hid") is not None and key_file(a.keys_dir, cur["hid"]).exists():
        stuck.append((cur["addr"], cur["hid"], cur.get("sha"), cur.get("sha") is not None))
    done[:] = []
    return [
        _fail(a, store, sink, addr, _stuck(a, addr, hid, sha, why, sure), hid)
        for addr, hid, sha, sure in stuck
    ]


def one(a, lr, store, cred, addr, wanted, batch: list[dict], work: Path, cur: dict, make_session):
    """One host through the key step. Returns (doc, facts, key sha256); raises
    ImportRefused. Everything the config write could refuse is checked BEFORE the install.
    ``cur`` records the host id and, once installed, the key's fingerprint (for a Ctrl-C)."""
    write.check_addr(store, a.config_dir, addr)
    kh_tmp = work / "known_hosts"
    pin_host_key(lr, store, addr, wanted, kh_tmp)
    pub = hid = None
    try:
        with make_session(lr, addr, a.user, cred, kh_tmp) as session:
            got = facts.read(session)
            got = dataclasses.replace(got, appliance_addr=access.route_source(lr, addr))  # I1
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


def write_all(a, store: Store, done: list, sink: Sink) -> dict[str, HostOutcome]:
    """Write the verified hosts of a no-config batch together; outcomes by host id."""
    docs = [d for d, *_ in done]
    ev: dict[str, dict] = {}
    for d, _g, sha in done:
        ev |= _undo_ev(a, d, sha)
    try:
        res = write.commit(store, a.config_dir, docs, a.by, ev, a.extra)
    except Exception as e:  # noqa: BLE001
        written, done[:] = list(done), []  # reported here: not again by a Ctrl-C
        out = {}
        for d, _g, sha in written:
            why = f"the config was not written ({_why(e)})"
            r = _stuck(a, d["addr"], d["id"], sha, why)
            out[d["id"]] = _fail(a, store, sink, d["addr"], r, d["id"])
        return out
    written, done[:] = list(done), []
    return {
        d["id"]: _imported(a, store, sink, d, g, sha, _where(res, i))
        for i, (d, g, sha) in enumerate(written)
    }


def _is_set(stop: threading.Event | None) -> bool:
    return stop is not None and stop.is_set()


def run_batch(
    a: BatchArgs,
    lr,
    store,
    cred,
    pairs: list[tuple[str, str]],
    make_session,
    sink: Sink,
    *,
    stop: threading.Event | None = None,
    expired: Callable[[], bool] | None = None,
) -> list[HostOutcome]:
    """Every pair through the import, one after another; one outcome per pair, in order."""
    cfg_exists = a.config_dir.is_dir() and bool(config_dir_versions(a.config_dir))
    out: list[HostOutcome | None] = [None] * len(pairs)
    pending: dict[str, int] = {}  # host id -> index, key installed, config write pending
    done: list[tuple[dict, object, str]] = []
    cur: dict = {}  # the host in progress (Ctrl-C)

    def settle(results) -> None:
        for o in results:
            out[pending[o.host_id]] = o

    try:
        for i, (addr, wanted) in enumerate(pairs):
            if _is_set(stop) or (expired is not None and expired()):
                break
            cur.clear()
            work = Path(tempfile.mkdtemp(prefix="autohotfix-import-"))  # 0700, one per attempt
            try:
                batch = [d for d, *_ in done]
                doc, got, sha = one(
                    a, lr, store, cred, addr, wanted, batch, work, cur, make_session
                )
                if cfg_exists:
                    try:
                        res = write.commit(
                            store, a.config_dir, [doc], a.by, _undo_ev(a, doc, sha), a.extra
                        )
                    except Exception as e:  # noqa: BLE001
                        raise _stuck(a, addr, doc["id"], sha, _why(e)) from None
                    cur.clear()  # written: a proposal, its key is meant to stay
                    out[i] = _imported(a, store, sink, doc, got, sha, _where(res, 0))
                else:
                    done.append((doc, got, sha))
                    pending[doc["id"]] = i
                    cur.clear()
            except ImportRefused as r:
                out[i] = _fail(a, store, sink, addr, r, cur.get("hid"))
            except Exception as e:  # noqa: BLE001 - one line, no traceback (frames may hold secrets)
                out[i] = _fail(a, store, sink, addr, ImportRefused("unexpected", type(e).__name__))
            finally:
                shutil.rmtree(work, ignore_errors=True)
        if done and _is_set(stop):
            settle(interrupted(a, store, done, {}, sink, STOPPED))  # no host in progress
        elif done:
            settle(write_all(a, store, done, sink).values())
    except KeyboardInterrupt:
        interrupted(a, store, done, cur, sink)
        raise
    return [o or HostOutcome(addr, "not_started") for o, (addr, _w) in zip(out, pairs, strict=True)]
