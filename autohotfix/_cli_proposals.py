# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix proposals list|add|approve|reject`: decide the open config proposals (spec §12.6).

`add` records a value only a person chooses (decision 0060, `_cli_proposals_add`).

`list` prints one line per open proposal: id, source, host, path and the value as JSON, cut
at 200 characters with "…" (`--json` gives everything). `reject` of an imported host's
``hosts[<id>]`` proposal also prints how to remove the key the import installed on it.

Exit 0 on success, 2 on a refusal (unknown id, not open, bad state), 3 when ``--base-version``
is not the current config version (the message names the current one),
4 when approve hit an OSError (the new version file may already exist), 5 when an
``inventory``, ``observe`` or ``person`` proposal was made against an older config version
(make it again; nothing was approved). A `person` proposal that breaks decision 0060 r2/r3
(a path or secret key a person may not add) is refused with exit 2 and stays open.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from autohotfix import _cli_proposals_add
from autohotfix._text import safe
from autohotfix.approve import PersonRefused, StaleProposal, VersionConflict, approve
from autohotfix.config.load import ConfigError
from autohotfix.importer import undo
from autohotfix.state.check import check_state
from autohotfix.state.store import Proposal, Store

VALUE_MAX = 200


def add_parsers(sub, parser_class) -> None:
    p = sub.add_parser("proposals", help="list, approve or reject config proposals")
    ps = p.add_subparsers(dest="action", required=True, parser_class=parser_class)
    ls = ps.add_parser("list")
    ls.add_argument("--state", required=True, type=Path)
    ls.add_argument("--host", default=None)
    ls.add_argument("--json", action="store_true")
    _cli_proposals_add.add_parser(ps)
    ap = ps.add_parser("approve")
    ap.add_argument("--state", required=True, type=Path)
    ap.add_argument("--config-dir", required=True, type=Path)
    ap.add_argument("--base-version", required=True, type=int)
    ap.add_argument("--by", required=True)
    ap.add_argument("ids", nargs="+", type=int, metavar="ID")
    rj = ps.add_parser("reject")
    rj.add_argument("--state", required=True, type=Path)
    rj.add_argument("--by", required=True)
    rj.add_argument("ids", nargs="+", type=int, metavar="ID")


def _view(p: Proposal) -> dict:
    return {
        "id": p.id,
        "created_at": p.created_at,
        "source": p.source,
        "host_id": p.host_id,
        "path": p.path,
        "value": p.value,
        "evidence": p.evidence,
        "status": p.status,
    }


def _fail(msg: str, code: int = 2) -> int:
    sys.stderr.write(f"autohotfix: {msg}\n")
    return code


def _short(value) -> str:
    """The value as one line of JSON, cut at VALUE_MAX characters (Minor 12)."""
    text = safe(json.dumps(value, sort_keys=True, ensure_ascii=False))
    return text if len(text) <= VALUE_MAX else text[: VALUE_MAX - 1] + "\u2026"


def _list(store: Store, a: argparse.Namespace) -> int:
    views = [_view(p) for p in store.open_proposals(a.host)]
    if a.json:
        sys.stdout.write(json.dumps(views, sort_keys=True) + "\n")
    else:
        for v in views:
            head = f"{v['id']} {v['source']} {v['host_id'] or '-'} {v['path']}"
            sys.stdout.write(f"{head} {_short(v['value'])}\n")
    return 0


def _approve(store: Store, a: argparse.Namespace) -> int:
    try:
        n = approve(store, a.config_dir, a.ids, a.by, a.base_version)
    except VersionConflict as e:
        return _fail(f"config is at version {e.current}", 3)
    except StaleProposal as e:
        return _fail(str(e), 5)
    except PersonRefused as e:  # decision 0060 r6: names the id and the rule, never the value
        return _fail(safe(str(e)))
    except (LookupError, ValueError, ConfigError) as e:
        return _fail(f"{type(e).__name__}: {e}")
    except OSError as e:  # the version file may be linked while the DB commit failed
        return _fail(f"{type(e).__name__} while approving: the new version may exist; check "
                     "the config dir and `proposals list` before retrying", 4)  # fmt: skip
    sys.stdout.write(f"approved {len(a.ids)} proposal(s): config is now version {n}\n")
    return 0


def _reject(store: Store, a: argparse.Namespace) -> int:
    try:
        store.set_proposal_status(a.ids, "rejected", a.by)
    except (LookupError, ValueError) as e:
        return _fail(f"{type(e).__name__}: {e}")
    sys.stdout.write(f"rejected {len(a.ids)} proposal(s)\n")
    for pid in a.ids:  # a rejected imported host keeps its key: say how to remove it (M7b)
        try:
            steps = undo.from_proposal(store.get_proposal(pid))
        except LookupError:
            continue
        if steps:
            sys.stdout.write(f"proposal {pid}: {steps}\n")
    return 0


def run(a: argparse.Namespace) -> int:
    if bad := check_state(a.state, getattr(a, "config_dir", None)):
        return _fail(bad)
    try:
        store = Store(a.state)
    except Exception as e:  # noqa: BLE001
        return _fail(f"{type(e).__name__}: {e}")
    try:
        if a.action == "add":
            return _cli_proposals_add.add(store, a, _fail)
        return {"list": _list, "approve": _approve, "reject": _reject}[a.action](store, a)
    finally:
        store.close()
