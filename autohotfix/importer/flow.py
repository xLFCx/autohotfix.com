# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One host's key step of the import, in order: generate, install, verify, remember the
host key (decision 0053 r5, r6, r7a). The config write comes after, for all hosts at once.

- known_hosts is checked read-only BEFORE the key exists, so its usual refusal changes
  nothing; it is re-checked under its lock when the line is appended after the verify.
- A refusal before the install changed anything deletes the local key pair only.
- Anything after the install may have changed authorized_keys (an uncertain install, a
  failed verify, a known_hosts refusal or write error): the undo removes exactly the
  installed line and deletes the local key pair. The ImportRefused then has
  ``after_write=True`` and says whether the remove worked; if it did not, it names the line
  by its key fingerprint, never the whole line.
"""

from __future__ import annotations

import os
from pathlib import Path

from autohotfix.importer import ImportRefused, install, keys, known_hosts
from autohotfix.importer.facts import ImportFacts
from autohotfix.importer.session import LoginSession
from autohotfix.localrun import LocalRunner
from autohotfix.target.keys import key_file


def _pinned(known_hosts_tmp: Path) -> str:
    """The one ``<addr> <type> <base64>`` line pin_host_key wrote."""
    try:
        fd = os.open(known_hosts_tmp, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            text = os.read(fd, 65536).decode("ascii", "replace")
        finally:
            os.close(fd)
    except OSError as e:
        raise ImportRefused(
            "known_hosts", f"cannot read the pinned key: {e.strerror}", True
        ) from None
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise ImportRefused("known_hosts", "the pinned known_hosts does not hold one key", True)
    return lines[0]


def _check_pinned(known_hosts_file: Path, addr: str, pinned: str) -> None:
    try:
        known_hosts.check(known_hosts_file, addr, pinned)
    except ValueError:
        raise ImportRefused(
            "known_hosts", "the pinned key is not one '<addr> <type> <base64>' line", True
        ) from None


def _undo(
    session: LoginSession, line: str, pub: keys.PubKey, keys_dir: Path, host_id: str,
    e: ImportRefused,
) -> ImportRefused:  # fmt: skip
    try:
        removed = install.remove(session, session.user, line)  # "removed" | "absent"
    except Exception:  # noqa: BLE001 - any failure of the remove is reported, never raised
        removed = ""
    try:
        keys.delete(keys_dir, host_id)
        local = "the local key was deleted"
    except OSError as oe:
        local = f"deleting the local key failed ({oe.strerror})"
    if removed == "removed":
        why = f"{e.why}; the installed line was removed and {local}"
    elif removed == "absent" and e.why == install.PARTIAL_LINE:
        why = f"{e.why}; {local}"  # the full line was never there; the fragment may be
    elif removed == "absent":
        why = f"{e.why}; the installed line was not found in authorized_keys and {local}"
    else:
        why = (f"{e.why}; the undo FAILED: remove the authorized_keys line of key {pub.sha256} "
               f"(comment autohotfix-{host_id}) by hand; {local}")  # fmt: skip
    return ImportRefused(e.step, why, False, after_write=True)


def install_key(
    lr: LocalRunner,
    session: LoginSession,
    keys_dir: Path,
    host_id: str,
    facts: ImportFacts,
    known_hosts_tmp: Path,
    known_hosts_file: Path,
) -> keys.PubKey:
    """Install and prove the appliance's own key for one host; raises ImportRefused."""
    addr, user = session.addr, session.user
    pinned = _pinned(known_hosts_tmp)
    _check_pinned(known_hosts_file, addr, pinned)
    pub = keys.generate(lr, keys_dir, host_id)
    try:
        line = install.authorized_line(facts.from_addr, pub.line)
    except ValueError:
        keys.delete(keys_dir, host_id)
        raise ImportRefused("install", "the appliance address is not an IP address") from None
    try:
        install.add(session, user, line)
    except ImportRefused as e:
        if not e.after_write:
            keys.delete(keys_dir, host_id)
            raise
        raise _undo(session, line, pub, keys_dir, host_id, e) from None
    except Exception as e:  # noqa: BLE001 - the script may have run: undo it
        why = f"the install did not complete ({type(e).__name__})"
        raise _undo(session, line, pub, keys_dir, host_id, ImportRefused("install", why)) from None
    try:
        install.verify(lr, addr, user, key_file(keys_dir, host_id), known_hosts_tmp, facts.uid)
        install.remember_host_key(known_hosts_file, addr, pinned)
    except ImportRefused as e:
        raise _undo(session, line, pub, keys_dir, host_id, e) from None
    except Exception as e:  # noqa: BLE001 - the line is installed: undo whatever went wrong
        raise _undo(
            session, line, pub, keys_dir, host_id, ImportRefused("verify", type(e).__name__)
        ) from None
    return pub
