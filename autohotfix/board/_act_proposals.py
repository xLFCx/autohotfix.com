# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board's three proposal actions (decision 0070 r3 to r7), dispatched by `_act` (ruling
P1): `proposals_approve`, `proposals_reject` and `sign_off`.

Each is one call of the shared function the CLI uses (`actions.proposals_approve`,
`proposals_reject`, `person_propose`) with via="board"; this module only picks the ids out of
the form and turns the CLI's exit code into the board's outcome words (0069 r5):

- approve: 0 done, 2 and 5 refused with the CLI's text, 3 refused with "config is at version
  <M>; review the proposals again", 4 "cannot tell: the new config version may exist; ...";
- reject: 0 done (an imported host's `hosts[<id>]` proposal adds that its key stays installed),
  2 refused;
- sign_off: refused before any write when the host is already approved or an approval proposal
  for it is open; else the `person` proposal `hosts[<id>].approved = true` (0060). It never
  approves: the proposal waits on the proposals page.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from autohotfix import actions
from autohotfix.importer import undo

NAMES = ("proposals_approve", "proposals_reject", "sign_off")
MAX_IDS = 50
BASE_RE = re.compile(r"\A[1-9][0-9]{0,8}\Z")
_ID_KEY = re.compile(r"\Ap[1-9][0-9]{0,11}\Z")
_MOVED = "; review the proposals again"
MAY_EXIST = (
    "cannot tell: the new config version may exist; reload the proposals page before retrying"
)
KEY_NOTE = " (its key stays installed on the host: see the README)"


def ids(form: dict[str, str]) -> list[int] | None:
    """The chosen proposal ids (0070 r4): every key `p<id>` with the value "1", 1 to 50 of
    them; None for any other set (a key starting with `p` that is not `p<id>`, a value that is
    not "1", none or more than 50), which `_act` answers with HTTP 400 naming `ids`. No read:
    an unknown or closed id is the action's own refusal."""
    got: list[int] = []
    for k, v in form.items():
        if not k.startswith("p"):
            continue
        if _ID_KEY.fullmatch(k) is None or v != "1":
            return None
        got.append(int(k[1:]))
    # The duplicate test is defensive: a parsed form dict cannot hold a key twice, and a second
    # spelling such as `p03` already failed the key regex above.
    if not 1 <= len(got) <= MAX_IDS or len(set(got)) != len(got):
        return None
    return got


_VERSION = re.compile(r"\Av([0-9]+)\.json\Z")


def busy(e: BaseException) -> bool:
    """A lock wait that ran out: sqlite's "database is locked" or "busy"."""
    return isinstance(e, sqlite3.OperationalError) and any(
        w in str(e).lower() for w in ("locked", "busy")
    )


def lock_wait_only(e: BaseException, ctx, f: dict[str, str]) -> bool:
    """True only when an approve that raised `e` provably wrote nothing: a busy or locked
    error, and no config version file above `base_version` exists (final review M2). Else the
    version may exist (C1): False when unsure, e.g. the directory cannot be listed."""
    if not busy(e):
        return False
    try:
        names = [p.name for p in Path(ctx.config_dir).iterdir()]
    except OSError:
        return False
    base = int(f["base_version"])
    return not any((m := _VERSION.fullmatch(n)) and int(m[1]) > base for n in names)


def _approval(host: str) -> str:
    return f"hosts[{host}].approved"


def call(name: str, f: dict[str, str], chosen: list[int], store, ctx, cfg, who):
    """The one shared action of `name` (0070 r3), via="board"."""
    via = "board"
    if name == "proposals_approve":
        base = int(f["base_version"])
        return actions.proposals_approve(
            store, ctx.config_dir, chosen, who.by, base, who.reason, via
        )
    if name == "proposals_reject":
        return actions.proposals_reject(store, chosen, who.by, who.reason, via)
    host = f["host"]  # sign_off: refused before any write (0070 r7)
    if any(h.id == host and h.approved for h in cfg.hosts):
        return actions.Result(2, f"host {host} is already approved")
    if any(p.path == _approval(host) for p in store.open_proposals(host)):
        return actions.Result(2, f"an approval proposal for {host} is already open")
    return actions.person_propose(
        store, ctx.config_dir, _approval(host), True, who.by, who.reason, via
    )


def outcome(name: str, chosen: list[int], r, props: list) -> tuple[str, str]:
    """(outcome, message) of a returned action. `props` are the proposals that were open
    before it (the reject's key note)."""
    if name == "proposals_approve" and r.code == 4:
        return "cannot tell", MAY_EXIST
    if r.code != 0:
        moved = _MOVED if name == "proposals_approve" and r.code == 3 else ""
        return "refused", f"refused: {r.out}{moved}"
    if name == "sign_off":
        pid, _ = r.out
        return "done", f"done: proposal {pid} added: approve it on the proposals page"
    note = ""
    if name == "proposals_reject" and any(
        p.id in chosen and undo.from_proposal(p) is not None for p in props
    ):
        note = KEY_NOTE
    return "done", f"done: {r.out}{note}"
