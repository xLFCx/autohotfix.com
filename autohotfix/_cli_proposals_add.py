# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix proposals add --state S --config-dir C --by WHO --path P (--value JSON |
--value-file F) [--reason R]`: record a `person` proposal (decision 0060).

Only the paths in `_person.ALLOWED` are accepted, a value with a secret-named key is refused
without echoing it (0044), and the newest config version must load with the value applied
(0042). The proposal's evidence is ``{base_version, reason, by}``; `proposals approve` refuses
it once the config has moved on (0054 r7). Nothing is written to the config here.

Exit 0 when the proposal was added (stdout: ``proposal <id> added: approve with proposals
approve --base-version N <id>``), 2 on any refusal (nothing recorded).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from autohotfix import _person
from autohotfix._text import safe
from autohotfix.config.load import ConfigError, _no_dupes
from autohotfix.config.write import load_live
from autohotfix.state.store import Store


def add_parser(ps) -> None:
    ad = ps.add_parser("add", help="propose a value only a person chooses (decision 0060)")
    ad.add_argument("--state", required=True, type=Path)
    ad.add_argument("--config-dir", required=True, type=Path)
    ad.add_argument("--by", required=True)
    ad.add_argument("--path", required=True)
    val = ad.add_mutually_exclusive_group(required=True)
    val.add_argument("--value", help="the value as JSON")
    val.add_argument("--value-file", type=Path, help="a file holding the value as JSON")
    ad.add_argument("--reason", default=None)


def _value(a: argparse.Namespace) -> object:
    """The value as parsed JSON; ValueError names what failed, never the text itself."""
    if a.value_file is not None:
        try:
            text = a.value_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise ValueError(f"cannot read --value-file: {type(e).__name__}") from None
    else:
        text = a.value
    try:
        return json.loads(text, object_pairs_hook=_no_dupes)
    except json.JSONDecodeError as e:  # its message has a position, not the text
        raise ValueError(f"the value is not valid JSON: {e.msg} at offset {e.pos}") from None
    except (ValueError, RecursionError) as e:  # a duplicate key, or nesting too deep
        raise ValueError(f"the value is not valid JSON: {type(e).__name__}: {e}") from None


def _current(cfg_dir: Path) -> tuple[int, dict]:
    """(N, raw document) of the live version; ConfigError when it does not load."""
    n, _ = load_live(cfg_dir)
    p = Path(cfg_dir) / f"v{n}.json"
    return n, json.loads(p.read_text(encoding="utf-8"))


def add(store: Store, a: argparse.Namespace, fail) -> int:
    try:
        value = _value(a)
    except ValueError as e:
        return fail(str(e))
    try:
        n, doc = _current(a.config_dir)
    except (ConfigError, OSError, ValueError) as e:
        return fail(f"cannot read the live config: {e}")
    if bad := _person.check(doc, a.path, value):
        return fail(safe(bad))
    evidence = {"base_version": n, "reason": a.reason, "by": a.by}
    try:
        pid = store.add_proposal("person", _person.host_id(a.path), a.path, value, evidence)
    except ValueError as e:
        return fail(f"{type(e).__name__}: {safe(str(e))}")
    sys.stdout.write(
        f"proposal {pid} added: approve with proposals approve --base-version {n} {pid}\n"
    )
    return 0
