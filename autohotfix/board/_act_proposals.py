# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The board's proposal actions (decision 0070 r3 to r7, 0075 r4), dispatched by `_act` (ruling
P1): `proposals_approve`, `proposals_reject`, `sign_off` and `safety_net`.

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
- safety_net (0075 r4; 0069 as amended 2026-12-01): refused before any write when the host
  already has a `hypervisor` block, a `hosts[<id>].hypervisor` proposal is open, the latest
  inventory document holds no well-formed `choice` (0075 r2; 0055 as amended 2026-12-01) for
  the host's current address and a configured proxmox connection, the document is newer than
  the one the page showed (`at`), "none" is ambiguous (a stored storage is named `none`), or
  the pick is neither "none" nor a stored target with `usable` true. Else the stored guest
  fields plus the pick, checked by `_hv.guest`, become the `person` proposal
  `hosts[<id>].hypervisor`. As sign_off, no ledger row: the proposal is the record.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from autohotfix import actions
from autohotfix.config import _hypervisors as _hv
from autohotfix.config import _validate as _v
from autohotfix.importer import undo
from autohotfix.state import inventory as _inventory
from autohotfix.views import setup as _setup

NAMES = ("proposals_approve", "proposals_reject", "sign_off", "safety_net")
MAX_IDS = 50
BASE_RE = re.compile(r"\A[1-9][0-9]{0,8}\Z")
# An inventory document's time as `datetime.isoformat()` writes a zone-aware one (0075 r4 as
# amended 2026-12-01): seconds, optional microseconds, a numeric offset.
AT_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{6})?"
    r"[+-][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{6})?)?\Z"
)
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


def storage_ok(name: str) -> bool:
    """A storage name by the config's own name rule (`_validate._name`), the `choice` field."""
    try:
        _v._name(name, "choice")
    except _v.Failure:
        return False
    return True


_GUEST_KEYS = frozenset({"kind", "cluster", "vmid", "node", "guest_type"})
_TARGET_KEYS = frozenset({"storage", "free", "need", "usable", "why"})


def _stored_choice(store, host, conns: frozenset[str]) -> tuple[str, dict | None] | None:
    """(the latest inventory document's time as ISO, its `sections.hypervisor.choice`) of
    `host` (0075 r2), or None when there is no readable document. The choice is None when any
    level of it is not the stored shape (the document may be old or hand-edited), when the
    document was taken of another address than the host's current one, or when its guest's
    cluster is not a configured proxmox connection (r4 as amended 2026-12-01)."""
    try:
        got = _inventory.latest_with_time(store, host.id)
    except (ValueError, TypeError):  # a zone-less time, or a stored blob that is not JSON
        return None
    if got is None:
        return None
    at, doc = got[0].isoformat(), got[1]
    if not isinstance(doc, dict) or not _setup.same_addr(doc.get("addr"), host.addr):
        return at, None
    sec = doc.get("sections")
    hv = sec.get("hypervisor") if isinstance(sec, dict) else None
    c = hv.get("choice") if isinstance(hv, dict) else None
    if not isinstance(c, dict):
        return at, None
    g, targets = c.get("guest"), c.get("targets")
    if not isinstance(g, dict) or g.keys() != _GUEST_KEYS or g.get("kind") != "proxmox":
        return at, None
    if not isinstance(g.get("cluster"), str) or g["cluster"] not in conns:
        return at, None
    if not isinstance(targets, list) or not all(
        isinstance(t, dict) and t.keys() == _TARGET_KEYS and isinstance(t["storage"], str)
        for t in targets
    ):
        return at, None
    return at, c


CHANGED = "inventory changed since the page was loaded; reload Setup"


def _safety_net(f: dict[str, str], store, ctx, cfg, who) -> actions.Result:
    """0075 r4: the pick `f["choice"]` for `f["host"]`, made from the page that showed the
    inventory document of time `f["at"]`, refused before any write."""
    host, pick = f["host"], f["choice"]
    path = f"hosts[{host}].hypervisor"
    if any(h.id == host and h.hypervisor is not None for h in cfg.hosts):
        return actions.Result(2, f"host {host} already has a safety net")
    if any(p.path == path for p in store.open_proposals(host)):
        return actions.Result(2, f"a safety-net proposal for {host} is already open")
    none_yet = actions.Result(2, f"no safety-net choice for {host}: run inventory")
    h = next((h for h in cfg.hosts if h.id == host), None)
    got = None if h is None else _stored_choice(store, h, _setup.proxmox_ids(cfg.hypervisors))
    if got is None:
        return none_yet
    if f.get("at") != got[0]:  # r4 as amended 2026-12-01: a newer document since the page
        return actions.Result(2, CHANGED)
    choice = got[1]
    if choice is None:
        return none_yet
    if pick == "none" and any(t["storage"] == "none" for t in choice["targets"]):
        return actions.Result(2, "storage none is ambiguous here: use proposals add")  # r4
    if pick != "none" and not any(
        t["storage"] == pick and t["usable"] is True for t in choice["targets"]
    ):
        return actions.Result(2, f"storage {pick} is not a usable backup storage for {host}")
    net = {"pre_risky": "none"} if pick == "none" else {"pre_risky": "backup",
                                                         "backup_storage": pick}  # fmt: skip
    value = {**choice["guest"], **net}
    try:
        _hv.guest(value, "$.hypervisor")
    except _v.Failure as e:  # the validator's text; `_act` redacts every message
        return actions.Result(2, str(e))
    return actions.person_propose(store, ctx.config_dir, path, value, who.by, who.reason, "board")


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
    if name == "safety_net":
        return _safety_net(f, store, ctx, cfg, who)
    host = f["host"]  # sign_off: refused before any write (0070 r7)
    if any(h.id == host and h.approved for h in cfg.hosts):
        return actions.Result(2, f"host {host} is already approved")
    if any(p.path == _approval(host) for p in store.open_proposals(host)):
        return actions.Result(2, f"an approval proposal for {host} is already open")
    return actions.person_propose(
        store, ctx.config_dir, _approval(host), True, who.by, who.reason, via
    )


def outcome(
    name: str, chosen: list[int], r, props: list, f: dict[str, str] | None = None
) -> tuple[str, str]:
    """(outcome, message) of a returned action. `props` are the proposals that were open
    before it (the reject's key note); `f` the action's fields (the safety_net message)."""
    if name == "proposals_approve" and r.code == 4:
        return "cannot tell", MAY_EXIST
    if r.code != 0:
        moved = _MOVED if name == "proposals_approve" and r.code == 3 else ""
        return "refused", f"refused: {r.out}{moved}"
    if name == "sign_off":
        pid, _ = r.out
        return "done", f"done: proposal {pid} added: approve it on the proposals page"
    if name == "safety_net":  # 0075 r4: host ids and storage names only; `_act` redacts it
        assert f is not None
        pid, _ = r.out
        h, s = f["host"], f["choice"]
        net = "backup to " + s if s != "none" else "none"
        return "done", f"safety net for {h}: proposal #{pid} ({net}); approve it on Proposals"
    note = ""
    if name == "proposals_reject" and any(
        p.id in chosen and undo.from_proposal(p) is not None for p in props
    ):
        note = KEY_NOTE
    return "done", f"done: {r.out}{note}"
