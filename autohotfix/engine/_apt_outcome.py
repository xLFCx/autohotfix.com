# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The `apt_outcome` row: what a COMPLETED apt plan of one host left pending (decision 0080
r5, ruling R16).

`_run_host._locked` appends one per host, at the very end of the host pass, only when this
run's apt plan completed (`plan.apt` is not None, the same condition that writes the index
refresh evidence) and nothing raised. So a run that skipped apt (the cadence wait, a busy dpkg,
a mode or probe failure, an index
that was not fully refreshed with nothing pending on it, a paused, held or lock-busy host, a kill switch before the plan) or
that crashed writes none, and the readers (`notify._apt_source`) keep the previous one.

Payload `{host, at, pending: [{name, installed, version, label, status, first_seen}], mode:
{watch, why, last_run, next_run}, counts: {security, regular}}` (the last two for the board,
ruling R28; a row of an older build lacks them); keys
may be added, readers ignore keys they do not know. When this run's apt vulnerability check
completed (`_run_apt_cve`, `HostPlan.apt_vulns`) it also carries `unoffered: [{source, ids,
fixed, first_seen}]` (fixes the host's apt sources do not offer; `first_seen` carries over per
(source, fixed)) and `unfixed: {binary: count}` (advisories with no known fix, never alerted).
A check that was off, not done or failed writes neither key: the alert is then held back. `pending`: one
entry per package of a security or unconfirmed labelled apt row (`label_rows`, ruling R9; a
change set's space-joined row is split into its members) with a new version (R6: a removal is
never pending) that did not apply: every status except an `apply_now` / `apply_in_window` row
whose change passed (why ends `; change <tag> passed`). A failed, refused or not-started change
stays pending (R11). `label` is `security` or `unconfirmed`. `first_seen` carries over from the
host's previous `apt_outcome` for the same (name, version), else it is this run's time.

Ruling R29: a row the CONFIG refused (`apt.exclude`, `apt.origins_off`: status `refused`
with the plan's own why) is counted nowhere: not in `pending` (so it never alerts) and not
in `counts`. The person excluded it on purpose; the host page still lists it. apt-mark
held, kept-back and phased rows still count (R26).

`after_reboot` (ruling for I1): the reboot change installs the reboot_work packages it was
handed AFTER this row was written; once that change passed, a NEW outcome is appended: the
host's newest one with the installed (name, version) pairs gone from `pending` and `counts`
recomputed, every other key kept, plus `installed_by: <tag>`. So a kernel the same run
installed never alerts (decision 0080 r5).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime

from autohotfix.apt.mode import AptMode
from autohotfix.engine._run_apt import APT
from autohotfix.engine.schedule import RowPlan
from autohotfix.state.store import Store

KIND = "apt_outcome"
LABELS = {"security update; ": "security", "security update (unconfirmed); ": "unconfirmed"}
_REGULAR = "regular update; "
_APPLIED = re.compile(r"; change \S+ passed$")
# R29: the whys `apt.preview` gives an excluded / origin-off row (`_run_apt._final` keeps them)
_CONFIG_REFUSED = re.compile(r"(excluded by config|origin \S.* switched off)$")


def _label(why: str) -> str | None:
    return next((v for k, v in LABELS.items() if why.startswith(k)), None)


def _members(r: RowPlan) -> list[tuple[str, str, str]]:
    """(name, installed, version) per package; a change set's fields are space-joined."""
    names, olds, news = r.name.split(), (r.installed or "").split(), (r.target or "").split()
    if len(olds) == len(names) == len(news):
        return list(zip(names, olds, news, strict=True))
    if len(names) == 1:
        return [(r.name, r.installed or "", r.target or "")]
    return [(n, "", r.target or "") for n in names]  # cannot be paired: the joined version


def config_refused(r: RowPlan) -> bool:
    """R29: an apt row the config refused (excluded by name, or its origin switched off), as
    `_run_apt._final` writes it; a change that was refused keeps another why (R11)."""
    why = r.why
    for k in (*LABELS, _REGULAR):
        why = why.removeprefix(k)
    return r.status == "refused" and bool(_CONFIG_REFUSED.match(why))


def pending(rows: list[RowPlan]) -> list[dict]:
    """The pending security entries of a host's finished, labelled rows (no first_seen)."""
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for r in rows:
        label = _label(r.why) if r.tree == APT and r.name else None
        if label is None or not r.target or config_refused(r):
            continue
        if r.status in ("apply_now", "apply_in_window") and _APPLIED.search(r.why):
            continue
        for name, old, new in _members(r):
            if (name, new) not in seen:
                seen.add((name, new))
                out.append({"name": name, "installed": old, "version": new, "label": label,
                            "status": r.status})  # fmt: skip
    return out


def counts(rows: list[RowPlan]) -> dict[str, int]:
    """Pending packages by kind for the board (ruling R28): `security` (an unconfirmed label
    counts as security) and `regular`, over the same rows and rules as `pending`."""
    out = {"security": 0, "regular": 0}
    seen: set[tuple[str, str, str]] = set()
    for r in rows:
        if r.tree != APT or not r.name or not r.target:
            continue
        label = _label(r.why)
        kind = "security" if label else ("regular" if r.why.startswith(_REGULAR) else None)
        if (
            kind is None
            or config_refused(r)
            or (r.status in ("apply_now", "apply_in_window") and _APPLIED.search(r.why))
        ):
            continue
        for name, _old, new in _members(r):
            if (kind, name, new) not in seen:
                seen.add((kind, name, new))
                out[kind] += 1
    return out


def _mode_payload(mode: AptMode) -> dict:
    def iso(d: datetime | None) -> str | None:
        return None if d is None else d.astimezone(UTC).isoformat(timespec="seconds")

    return {"watch": mode.watch, "why": mode.why.replace("/", " ")[:200],
            "last_run": iso(mode.last_run), "next_run": iso(mode.next_run)}  # fmt: skip


def _carried(p: object, field: str, a: str, b: str) -> dict[tuple[str, str], str]:
    """(x[a], x[b]) -> first_seen from the previous outcome's list `field`; a malformed one
    gives nothing (the clock restarts, never a crash of the run)."""
    items = p.get(field) if isinstance(p, dict) else None
    out: dict[tuple[str, str], str] = {}
    for x in items if isinstance(items, list) else ():
        if isinstance(x, dict) and all(isinstance(x.get(k), str) for k in (a, b, "first_seen")):
            out.setdefault((x[a], x[b]), x["first_seen"])
    return out


def record(
    store: Store,
    host_id: str,
    rows: list[RowPlan],
    now: datetime,
    vulns: dict | None = None,
    mode: AptMode | None = None,
) -> int:
    """Append the host's `apt_outcome` row; returns its id. Raises on a store error. `vulns`
    is `HostPlan.apt_vulns` ({unoffered, unfixed}, or None: no completed check). `mode`
    (`HostPlan.apt_mode`) adds `mode: {watch, why, last_run, next_run}` and `counts:
    {security, regular}` for the board (ruling R28)."""
    at = now.astimezone(UTC).isoformat(timespec="microseconds")
    prev = store.ledger_newest(KIND, 1, host_id=host_id)
    p = prev[0].payload if prev else None
    carried = _carried(p, "pending", "name", "version")
    pend = [x | {"first_seen": carried.get((x["name"], x["version"]), at)} for x in pending(rows)]
    payload = {"host": host_id, "at": at, "pending": pend}
    if mode is not None:
        payload["mode"] = _mode_payload(mode)
        payload["counts"] = counts(rows)
    if vulns is not None:
        seen = _carried(p, "unoffered", "source", "fixed")
        payload["unoffered"] = [
            x | {"first_seen": seen.get((x["source"], x["fixed"]), at)} for x in vulns["unoffered"]
        ]
        payload["unfixed"] = dict(vulns["unfixed"])
    return store.ledger_append(KIND, host_id, payload)


def after_reboot(
    store: Store, host_id: str, installed: Iterable[tuple[str, str]], tag: str
) -> int | None:
    """I1: append a copy of the host's newest outcome with the (name, version) pairs a PASSED
    reboot change installed removed from `pending`; `counts.security` loses the removed
    entries and `counts.regular` the installed pairs that were not pending (regular rows).
    Every other key is kept; `installed_by` names the change. None (nothing written) when
    nothing was installed or there is no readable outcome to amend. Raises on a store error."""
    gone = {(n, v) for n, v in installed if n and v}
    if not gone:
        return None
    prev = store.ledger_newest(KIND, 1, host_id=host_id)
    p = prev[0].payload if prev else None
    pend = p.get("pending") if isinstance(p, dict) else None
    if not isinstance(pend, list):
        return None
    keep = [x for x in pend
            if not (isinstance(x, dict) and (x.get("name"), x.get("version")) in gone)]  # fmt: skip
    removed = {(x["name"], x["version"]) for x in pend if x not in keep}
    payload = dict(p) | {"pending": keep, "installed_by": tag}
    c = p.get("counts")
    if isinstance(c, dict) and all(
        isinstance(c.get(k), int) and not isinstance(c.get(k), bool)
        for k in ("security", "regular")
    ):
        payload["counts"] = c | {
            "security": max(0, c["security"] - len(removed)),
            "regular": max(0, c["regular"] - len(gone - removed)),
        }
    return store.ledger_append(KIND, host_id, payload)
