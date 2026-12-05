# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Re-key one ALREADY-CONFIGURED imported host after the appliance's address changed (launch
review B3, decision 0053 as amended 2026-12-05).

The host's own ``autohotfix-<id>`` line in ``~<ssh_user>/.ssh/authorized_keys`` is REPLACED by
the same key and comment with the new ``from=`` (the appliance address as the host sees it now).
It uses the person's one-time credential, like an import. In order:

1. The appliance's public key for the id is read (``keys.read_pub``); none: refused.
2. The session's host key: the lines known_hosts already pins for the address. With none (the
   person forgot a changed key), the person's chosen fingerprint goes through the import's
   ``pin_host_key`` (discovery record AND a fresh strict re-scan) and is remembered after the
   verify. A fingerprint sent while a key is pinned is refused (forget it first).
3. Login, the facts (``from_addr`` as the host sees the appliance now).
4. ``install.inspect`` reads the lines commented ``autohotfix-<id>`` or holding the appliance's
   key (p27 G5: a line with an extra word or another comment is seen) exactly as they are (split
   on \n only). A line holding any other control character (a CRLF line's \r, \x0c, ...) is
   refused with nothing changed: the exact-line remove could not match it (fix round 1, I2).
   Then exactly one line, of the appliance's shape and holding the appliance's key for that id,
   or refused with nothing changed ("another key or options" / "ambiguous"). Two exceptions:
   - {the old line, exactly the new line} is an earlier re-key that stopped after its add: it
     RESUMES at the verify and the remove (M2).
   - No line at all (a rebuilt host, r6): refused with the exact line to paste, UNLESS this same
     re-key carries the person's confirmed host-key fingerprint (the key was forgotten and is
     pinned by this action): then the line is INSTALLED (same id and key, current from=) and
     proven like an import (I3), after the import's privilege check (root, or sudo NOPASSWD:
     ALL: ``facts.privilege``, p27 G5).
5. Already the new line: nothing is written (idempotent), the verify still runs.
6. Otherwise the new line is APPENDED (``install.add``), proven by a fresh ssh with the key only
   (``install.verify``), and only then is the old line removed (``install.remove``: that exact
   line, every other line kept). A failed add or verify removes the new line again; a failed
   remove, or an old line no longer there, is ``old_removed`` false with a note.

No other line is ever touched. ``host_rekeyed`` {host, addr, user, from_addr, appliance_addr,
old_from_addr, key_sha256, changed, old_removed, installed, resumed} or ``host_rekey_failed``
{host, addr, step, why} is appended, with the board's by/reason/via merged last.
``appliance_addr`` (``access.route_source``, None when unreadable) tells NAT apart (I1).
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from autohotfix.config.addr import canonical
from autohotfix.importer import ImportRefused, access, facts, install, keys, known_hosts
from autohotfix.importer.flow import _pinned
from autohotfix.importer.session import pin_host_key
from autohotfix.state.store import Store
from autohotfix.target.keys import key_file

STEP = "rekey"
REKEYED = "host_rekeyed"
FAILED = "host_rekey_failed"


@dataclass(frozen=True)
class Rekeyed:
    host: str
    changed: bool  # False: the line already allowed the new address
    old_removed: bool  # False: the old line may remain (the remove failed or found nothing)
    note: str = ""
    installed: bool = False  # True: there was no line; it was installed (I3)


def _refuse(why: str, did_not_run: bool = False, after_write: bool = False) -> ImportRefused:
    return ImportRefused(STEP, why, did_not_run, after_write=after_write)


def _pin(lr, store: Store, kh: Path, addr: str, wanted: str | None, tmp: Path) -> str | None:
    """Write the session's known_hosts; the line to remember afterwards (None: already pinned)."""
    lines = known_hosts.pinned(kh, addr)
    if lines:
        if wanted:
            raise ImportRefused(
                "host_key", f"a host key is already pinned for {addr}; forget it first"
            )
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, "".join(f"{ln}\n" for ln in lines).encode("ascii"))
        finally:
            os.close(fd)
        return None
    if not wanted:
        raise ImportRefused(
            "host_key", f"no host key is pinned for {addr}: choose its fingerprint to pin it"
        )
    pin_host_key(lr, store, addr, wanted, tmp)
    return _pinned(tmp)


def _control(line: str) -> bool:
    return any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in line)


def _plan(found: list[str], new: str, pub: keys.PubKey, host_id: str, user: str,
          confirmed: bool) -> tuple[str | None, str]:  # fmt: skip
    """(the old line or None, the mode: same / replace / resume / install); refusals change
    nothing."""
    comment = f"autohotfix-{host_id}"
    if any(_control(ln) for ln in found):
        raise _refuse(f"an authorized_keys line of user {user} commented {comment} holds a "
                      "control character (a Windows line ending, for example); nothing was "
                      f"changed; replace it by hand with this one line: {new}")  # fmt: skip
    if not found:
        if confirmed:
            return None, "install"
        raise _refuse(f"no authorized_keys line of user {user} is commented {comment}; nothing "
                      f"was changed; put this one line in its authorized_keys: {new} (or, for a "
                      "rebuilt host: Forget host key, then re-key choosing its new fingerprint, "
                      "which installs it)")  # fmt: skip
    ours = [ln for ln in found if install.line_key(ln) == pub.line]
    if len(found) == 2 and len(ours) == 2 and new in found and found[0] != found[1]:
        return next(ln for ln in found if ln != new), "resume"
    if len(found) > 1:
        raise _refuse(f"{len(found)} authorized_keys lines of user {user} are commented "
                      f"{comment}; nothing was changed; keep one of them by hand")  # fmt: skip
    if not ours:  # p27 G5 (G3 a): our key with an extra word or another comment lands here too
        raise _refuse(f"the authorized_keys line commented {comment} or holding the appliance's "
                      "key is not the line the appliance installed (another key, other options, "
                      "another comment or an extra word); nothing was changed; replace it by hand "
                      f"with this one line: {new}")  # fmt: skip
    return found[0], ("same" if found[0] == new else "replace")


def _remove_old(session, user: str, old: str) -> tuple[bool, str]:
    try:
        word = install.remove(session, user, old)
    except ImportRefused as e:
        return False, (f"the old line could not be removed ({e.why}); it allows only the old "
                       "address: remove it by hand")  # fmt: skip
    if word != "removed":
        return False, ("the old line was not there any more when it was to be removed: check "
                       "the host's authorized_keys by hand")  # fmt: skip
    return True, ""


def _undo_new(session, user: str, new: str, e: ImportRefused) -> ImportRefused:
    try:
        gone = install.remove(session, user, new)
    except Exception:  # noqa: BLE001 - reported, never raised
        gone = ""
    if gone in ("removed", "absent"):
        why = f"{e.why}; the new line was removed again and the old line was kept"
    else:
        why = (f"{e.why}; the undo FAILED: both lines may be in authorized_keys; remove the one "
               "whose from= is not the appliance's address by hand")  # fmt: skip
    return ImportRefused(e.step, why, False, after_write=True)


def rekey(
    lr, store: Store, host, cred, wanted: str | None, keys_dir: Path, kh: Path, make_session,
    extra: dict[str, str] | None = None,
) -> Rekeyed:  # fmt: skip
    """Re-key ``host`` (a config Host); ledgered either way. Raises ImportRefused."""
    try:
        out, payload = _rekey(lr, store, host, cred, wanted, Path(keys_dir), Path(kh), make_session)
    except ImportRefused as r:
        _ledger(store, FAILED, host.id, {"host": host.id, "addr": host.addr, "step": r.step,
                                         "why": r.why}, extra)  # fmt: skip
        raise
    except Exception as e:  # noqa: BLE001 - one line, no traceback (frames may hold secrets)
        r = _refuse(f"unexpected: {type(e).__name__}", after_write=True)
        _ledger(store, FAILED, host.id, {"host": host.id, "addr": host.addr, "step": r.step,
                                         "why": r.why}, extra)  # fmt: skip
        raise r from None
    _ledger(store, REKEYED, host.id, payload, extra)
    return out


def _ledger(store: Store, kind: str, host_id: str, payload: dict, extra) -> None:
    store.ledger_append(kind, host_id, payload | (extra or {}))


def _rekey(lr, store, host, cred, wanted, keys_dir, kh, make_session) -> tuple[Rekeyed, dict]:
    if not keys.IMPORT_ID_RE.fullmatch(host.id):
        raise _refuse("only an imported host (an h_ id) can be re-keyed")
    addr, user = canonical(host.addr), host.ssh_user
    try:
        ipaddress.IPv4Address(addr)
    except ValueError:
        raise _refuse("only a host with an IPv4 address can be re-keyed (as import)") from None
    pub = keys.read_pub(keys_dir, host.id)
    if pub is None:
        raise _refuse(f"the appliance has no usable key for {host.id}", True)
    work = Path(tempfile.mkdtemp(prefix="autohotfix-rekey-"))  # 0700
    try:
        tmp = work / "known_hosts"
        remember = _pin(lr, store, kh, addr, wanted, tmp)
        with make_session(lr, addr, user, cred, tmp) as session:
            got = facts.read(session)
            try:
                new = install.authorized_line(got.from_addr, pub.line)
            except ValueError:
                raise _refuse("the appliance address is not an IP address") from None
            found = install.inspect(session, user, f"autohotfix-{host.id}", pub.line.split()[1])
            old, mode = _plan(found, new, pub, host.id, user, remember is not None)
            if mode == "install":  # an import of a configured host: the import's check (G3 b)
                facts.privilege(session, user, got.uid)
            key = key_file(keys_dir, host.id)
            if mode in ("replace", "install"):
                install.add(session, user, new)  # raises before or after a write
                try:
                    install.verify(lr, addr, user, key, tmp, got.uid)
                    if remember:
                        known_hosts.remember(kh, addr, remember)
                except ImportRefused as e:
                    raise _undo_new(session, user, new, e) from None
            else:  # same / resume: the new line is already there; prove it, never remove it
                install.verify(lr, addr, user, key, tmp, got.uid)
                if remember:
                    known_hosts.remember(kh, addr, remember)
            old_removed, note = True, ""
            if mode in ("replace", "resume"):
                old_removed, note = _remove_old(session, user, old)
            appliance = access.route_source(lr, addr)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    payload = {
        "host": host.id,
        "addr": addr,
        "user": user,
        "from_addr": got.from_addr,
        "appliance_addr": appliance,
        "old_from_addr": old.split('"', 2)[1] if old else None,
        "key_sha256": pub.sha256,
        "changed": mode != "same",
        "old_removed": old_removed if old else None,
        "installed": mode == "install",
        "resumed": mode == "resume",
    }
    return Rekeyed(host.id, mode != "same", old_removed, note, mode == "install"), payload
