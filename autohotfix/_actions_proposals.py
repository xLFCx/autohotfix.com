# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The proposal actions the CLI and the board share (decision 0070 r3), re-exported by
`actions`.

Each returns a Result whose code is the CLI's exit code and whose `out` is its text: the CLI
prints it unchanged, the board turns it into an outcome. Reader and lock errors (sqlite3.Error)
are not caught, as for the control actions (0021). `via=None` writes the CLI's rows byte for
byte; `via="board"` adds `via` (and `reason` where the CLI records none). Decisions 0054 r7,
0060, 0070 r5 to r7.
"""

from __future__ import annotations

import json
from pathlib import Path

from autohotfix import _person
from autohotfix._result import Result
from autohotfix._text import safe
from autohotfix.approve import PersonRefused, StaleProposal, VersionConflict, approve
from autohotfix.config.load import ConfigError
from autohotfix.config.write import load_live
from autohotfix.state.store import Store

REJECTED = "proposals_rejected"  # the ledger row of a rejection (0070 r6)


def _via(via: str | None) -> None:
    if via not in (None, "board"):
        raise ValueError(f"via {via!r}")


def may_exist_text(e: BaseException) -> str:
    """The code-4 text: approve failed after the new version may have been linked."""
    return (
        f"{type(e).__name__} while approving: the new version may exist; "
        "check the config dir and `proposals list` before retrying"
    )


def proposals_approve(
    store: Store,
    cfg_dir: Path,
    ids: list[int],
    by: str,
    base_version: int,
    reason: str | None,
    via: str | None,
) -> Result:
    """`approve` the ids onto config version `base_version` (0070 r5). Codes: 0 done, 2 a
    refusal, 3 the config is at another version, 4 an OSError (the new version may exist),
    5 a stale proposal."""
    _via(via)
    try:
        n = approve(store, cfg_dir, ids, by, base_version, reason=reason, via=via)
    except VersionConflict as e:
        return Result(3, f"config is at version {e.current}")
    except StaleProposal as e:
        return Result(5, str(e))
    except PersonRefused as e:  # decision 0060 r6: names the id and the rule, never the value
        return Result(2, safe(str(e)))
    except (LookupError, ValueError, ConfigError) as e:
        return Result(2, f"{type(e).__name__}: {e}")
    except OSError as e:  # the version file may be linked while the DB commit failed
        return Result(4, may_exist_text(e))
    return Result(0, f"approved {len(ids)} proposal(s): config is now version {n}")


def proposals_reject(
    store: Store, ids: list[int], by: str, reason: str | None, via: str | None
) -> Result:
    """Decide the ids `rejected` and write ONE `proposals_rejected` row `{"ids": [...]}` (plus
    `via` and `reason` from the board) in the same transaction (0070 r6). Code 0 or 2."""
    _via(via)
    payload: dict = {"ids": list(ids)}
    if via is not None:
        payload |= {"via": via, "reason": reason}
    try:
        with store.claim_proposals(ids, "rejected", by) as claim:
            claim.ledger(REJECTED, None, payload)
    except (LookupError, ValueError) as e:
        return Result(2, f"{type(e).__name__}: {e}")
    return Result(0, f"rejected {len(ids)} proposal(s)")


def _current(cfg_dir: Path) -> tuple[int, dict]:
    """(N, raw document) of the live version; ConfigError when it does not load."""
    n, _ = load_live(cfg_dir)
    p = Path(cfg_dir) / f"v{n}.json"
    return n, json.loads(p.read_text(encoding="utf-8"))


def person_propose(
    store: Store,
    cfg_dir: Path,
    path: str,
    value: object,
    by: str,
    reason: str | None,
    via: str | None,
    extra_evidence: dict | None = None,
) -> Result:
    """Record a `person` proposal through the rules of `proposals add` (0060): code 0 with
    out `(id, N)`, else 2 with the refusal. Evidence `{base_version, reason, by}` (+ `via`),
    then `extra_evidence` merged after them; a key that collides with a fixed one is a
    programming error (ValueError)."""
    _via(via)
    if extra_evidence and (
        clash := {"base_version", "reason", "by", "via"} & extra_evidence.keys()
    ):
        raise ValueError(f"extra_evidence reuses fixed key(s): {sorted(clash)}")
    try:
        n, doc = _current(cfg_dir)
    except (ConfigError, OSError, ValueError) as e:
        return Result(2, f"cannot read the live config: {e}")
    if bad := _person.check(doc, path, value):
        return Result(2, safe(bad))
    evidence: dict = {"base_version": n, "reason": reason, "by": by}
    if via is not None:
        evidence["via"] = via
    if extra_evidence:
        evidence.update(extra_evidence)
    try:
        pid = store.add_proposal("person", _person.host_id(path), path, value, evidence)
    except ValueError as e:
        return Result(2, f"{type(e).__name__}: {safe(str(e))}")
    return Result(0, (pid, n))
