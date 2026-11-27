# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Import: a one-time login installs the appliance's own key for a host (decision 0053).

The person's credential is used for one session and leaves no trace (decision 0044): a
Password's bytes live only in a bytearray, never in a ``str``, and no repr shows them.

What the wipe cannot reach (Minor 10): Python hands the password over in IMMUTABLE objects
before it reaches the bytearray, and those cannot be zeroed. ``sys.stdin.buffer.read()``
(``--password-stdin``) returns a ``bytes`` (and the buffered reader keeps its own buffer);
``getpass.getpass()`` returns a ``str`` (and its ``.encode()`` another ``bytes``); the
askpass helper's ``os.read`` returns a ``bytes`` per chunk. They stay in this process's
memory until the allocator reuses it. Nothing writes them anywhere: they never reach argv,
the environment, a file, the ledger, a log or output. ``wipe()`` zeroes only our bytearray.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


class ImportRefused(Exception):
    """The import stops at ``step``; ``why`` is a fixed text that never holds a secret.

    ``did_not_run`` is True when a check could not run (a re-scan, probe or MAC read that
    failed: decision 0021), and False for a policy refusal (host key, OS, privilege, login).
    ``after_write`` is True when the target's authorized_keys may have been changed before
    the import stopped (its undo ran; ``why`` says whether the undo worked).
    """

    def __init__(
        self, step: str, why: str, did_not_run: bool = False, *, after_write: bool = False
    ) -> None:
        super().__init__(f"{step}: {why}")
        self.step = step
        self.why = why
        self.did_not_run = did_not_run
        self.after_write = after_write


class Password:
    """A login password. Only ``value`` holds it; ``wipe()`` zeroes it after the session."""

    __slots__ = ("value",)

    def __init__(self, value: bytearray) -> None:
        if not isinstance(value, bytearray):
            raise TypeError("a password is a bytearray, never str or bytes")
        self.value = value

    def wipe(self) -> None:
        self.value[:] = bytes(len(self.value))

    def __repr__(self) -> str:
        return "Password(<hidden>)"

    __str__ = __repr__

    def __reduce__(self):  # never pickled, so never written anywhere by accident
        raise TypeError("a Password cannot be pickled")


@dataclass(frozen=True)
class LoginKey:
    """The person's own private key, used in place and never copied (decision 0053 r1)."""

    path: Path


Credential = Password | LoginKey
