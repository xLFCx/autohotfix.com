# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""npm lane: the dependency problems `npm ls --all --json` reports (decision 0020).

`baseline` is a read in the preview: a failure raises _Stop("did_not_run").
`dependency_check` runs after install and only records a step.

A problem's text holds versions, so an old problem of an updated package reads differently after
the update. Problems are therefore compared by key (0020, amended 2026-12-22): kind, package,
path and who requires it, without versions. A text that does not have npm's shape, or an
`invalid` whose requirer the tree does not name, is its own key: compared as written.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass

from autohotfix.lanes._common import _Lane, _short, _Stop
from autohotfix.lanes.npm._consts import _T_LS

_NAME = r"((?:@[^@/\s]+/)?[^@/\s]+)"
_AT_PATH = re.compile(r"(invalid|extraneous): " + _NAME + r"@\S* (/.*)")
_MISSING = re.compile(r"missing: " + _NAME + r"@.*, required by " + _NAME + r"@\S*")
# npm: `"<spec>" from <lock path of the requirer | the root project>`, joined with ", "
_FROM = re.compile(r'"(?:[^"\\]|\\.)*" from ([^",]+)')
_FROMS = re.compile(_FROM.pattern + r"(?:, " + _FROM.pattern + r")*")


@dataclass(frozen=True)
class Problem:
    text: str
    keys: frozenset[tuple[str, ...]]


def _requirers(doc: dict) -> dict[str, set[str]]:
    """`invalid` problem text -> who requires another version, from every item of the tree
    (npm lists a deduped package once per requirer, each time with the ones seen so far)."""
    out: dict[str, set[str]] = {}
    unread: set[str] = set()
    todo = [doc]
    while todo:
        item = todo.pop()
        deps = item.get("dependencies")
        if isinstance(deps, dict):
            todo.extend(d for d in deps.values() if isinstance(d, dict))
        why, texts = item.get("invalid"), item.get("problems")
        if item is doc or not isinstance(texts, list):
            continue  # the root repeats every problem of the tree
        for text in texts:
            if not isinstance(text, str) or not text.startswith("invalid: "):
                continue
            if isinstance(why, str) and _FROMS.fullmatch(why):
                out.setdefault(text, set()).update(_FROM.findall(why))
            else:
                unread.add(text)
    return {t: who for t, who in out.items() if t not in unread}


def _keys(text: str, requirers: dict[str, set[str]]) -> frozenset[tuple[str, ...]]:
    if (m := _MISSING.fullmatch(text)) is not None:
        return frozenset({("missing", m[1], m[2])})
    if (m := _AT_PATH.fullmatch(text)) is not None:
        if m[1] == "extraneous":
            return frozenset({("extraneous", m[2], m[3])})
        if who := requirers.get(text):  # one key per requirer: another one is a new problem
            return frozenset(("invalid", m[2], m[3], w) for w in who)
    return frozenset({(text,)})


def _count(problems: tuple[Problem, ...]) -> Counter[tuple[str, ...]]:
    return Counter(k for p in problems for k in p.keys)


def _ls_problems(
    lane: _Lane, name: str, home: str, extra: tuple[str, ...] = ()
) -> tuple[Problem, ...] | None:
    argv = ["npm", "ls", "--all", "--json", "--prefix", lane.tree.path, *extra]
    res = lane.call(name, argv, timeout=_T_LS, home=home)
    if res is None:
        return None
    if res.rc not in (0, 1):
        lane.miss(name, f"npm ls exited {res.rc}: {_short(res.stderr)}")
        return None
    try:
        doc = json.loads(res.stdout)
        if not isinstance(doc, dict):
            raise TypeError("not a JSON object")
        problems = doc.get("problems", [])
        if not isinstance(problems, list) or not all(isinstance(p, str) for p in problems):
            raise TypeError("problems is not a list of strings")
    except (ValueError, TypeError) as e:  # JSONDecodeError, UnicodeDecodeError included
        lane.miss(name, f"npm ls output unreadable: {e}"[:300])
        return None
    who = _requirers(doc)
    return tuple(Problem(p, _keys(p, who)) for p in problems)


def baseline(lane: _Lane, home: str, extra: tuple[str, ...] = ()) -> tuple[Problem, ...]:
    """0020: the problems `npm ls` reports before anything is installed. ``extra``: the
    preview's temp cache/logs flags (final review I3)."""
    found = _ls_problems(lane, "dependency_baseline", home, extra)
    if found is None:
        raise _Stop("did_not_run")
    n = len(found)
    lane.step("dependency_baseline", True, f"{n} existing problem{'s' * (n != 1)}" if n else "none")
    return found


def dependency_check(lane: _Lane, home: str, before: tuple[Problem, ...]) -> bool:
    """0020: any problem absent from the baseline, or one more of a kind than it had, fails the
    row. False also when the check could not run."""
    found = _ls_problems(lane, "dependency_check", home)
    if found is None:
        return False
    had, now = _count(before), _count(found)
    new = [p.text for p in found if any(now[k] > had[k] for k in p.keys)]
    if new:
        lane.step("dependency_check", False, "new: " + "; ".join(new)[:500])
        return False
    old = f" ({len(found)} existing)" if found else ""
    lane.step("dependency_check", True, f"no new problems{old}")
    return True
