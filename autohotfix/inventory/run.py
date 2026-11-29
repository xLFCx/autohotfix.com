# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One host's inventory: probes, facts document, proposals, ledger row (decisions 0054, 0055).

A host that cannot be reached is did_not_run: nothing is proposed, and the document is still
stored with its failed sections. Once the connection is lost nothing more is sent. On a
reachable host a failed section is a note, proposes nothing for itself (0054 r9) and leaves
the outcome `passed`; a section that depends on a failed one is not read at all.

The document never holds ExecStart lines, crontab text, nginx text or any secret.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from autohotfix.config import _path
from autohotfix.config import _validate as v
from autohotfix.config.model import Config, Host
from autohotfix.hypervisor.base import Backend
from autohotfix.inventory import _hv_match, info, probes, propose, trees, units, web
from autohotfix.inventory.probes import Section, fail
from autohotfix.state import inventory as docs
from autohotfix.state.store import Store
from autohotfix.target.runner import Runner, TargetUnreachable

LEDGER_KIND = "inventory_run"


@dataclass(frozen=True)
class InventoryResult:
    outcome: str  # "passed" | "did_not_run"
    proposal_ids: list[int]
    notes: list[str]


class _Watch:
    """Passes calls through; after the first TargetUnreachable nothing more is sent."""

    def __init__(self, runner: Runner, host_id: str) -> None:
        self._runner, self._id = runner, host_id
        self.lost: str | None = None

    def run(self, argv: list[str], **kw: Any):
        if self.lost is not None:
            raise TargetUnreachable(self._id, "not sent: the host was lost earlier")
        try:
            return self._runner.run(argv, **kw)
        except TargetUnreachable as e:
            self.lost = str(e)[:200]
            raise


def proposed_hosts(store: Store, cfg: Config | None) -> list[tuple[str, Host | None, str]]:
    """(id, Host | None, why) for every open whole-host proposal whose id is not in config,
    built with the loader's own host builder (decision 0042)."""
    have = {h.id for h in cfg.hosts} if cfg else set()
    out: list[tuple[str, Host | None, str]] = []
    for p in store.open_proposals():
        segs = _path.parse(p.path)
        if len(segs) != 1 or segs[0][0] != "hosts" or segs[0][1] in have:
            continue
        hid = str(segs[0][1])
        try:
            if not isinstance(p.value, dict) or p.value.get("id") != hid:
                raise v.Failure(f"$.hosts[{hid}].id", f"must be '{hid}'")
            out.append((hid, v._host(p.value, f"$.hosts[{hid}]"), ""))
        except v.Failure as e:
            out.append((hid, None, f"proposal for {hid} does not validate: {e}"))
    return out


def _sec(s: Section, data: Any = None) -> dict:
    if not s.ok:
        return {"ok": False, "why": s.why}
    return {"ok": True, "data": data, **({"note": s.why} if s.why else {})}


def _probe(w: _Watch, s: dict[str, Section]) -> None:
    """Fills `s` section by section, so an unexpected error keeps what was read."""
    s["os"] = probes.os_facts(w)
    s["services"] = units.services(w)
    svcs = s["services"].data.services if s["services"].ok else ()
    s["listeners"] = (units.listeners(w, svcs) if s["services"].ok
                      else fail("not read: the services section failed"))  # fmt: skip
    s["trees"] = trees.find(w)
    if s["trees"].ok and s["listeners"].ok:
        s["web"] = web.read(w, s["trees"].data.trees, s["listeners"].data)
    else:
        s["web"] = fail("not read: needs the trees and listeners sections")
    found = s["trees"].data.trees if s["trees"].ok else ()
    s["info"] = info.read(w, tuple(sorted({t.owner for t in found if t.managed})))
    if not s["trees"].ok:  # no owners known: the cron part is not "no crontabs"
        parts = dict(s["info"].data, cron={"ok": False, "why": "not read: trees section failed"})
        s["info"] = Section(
            False, parts, "; ".join(filter(None, [s["info"].why, "cron: no trees"]))
        )


def _doc_sections(s: dict[str, Section]) -> dict:
    """Every section read so far; one that was never reached reads as "not read"."""
    s = dict(s)
    for k in ("os", "services", "listeners", "trees", "web"):
        s.setdefault(k, fail("not read"))
    d = {k: _sec(s[k]) for k in s}
    if s["os"].ok:
        d["os"]["data"] = asdict(s["os"].data)
    if s["services"].ok:
        sl = s["services"].data
        d["services"]["data"] = {
            "names": [x.name for x in sl.services],
            "skipped": list(sl.skipped),
        }
    if s["listeners"].ok:
        ls = s["listeners"].data
        d["listeners"]["data"] = {"ports": {u: list(p) for u, p in ls.ports.items()},
                                  "unattributed": list(ls.unattributed)}  # fmt: skip
    if s["trees"].ok:
        tl = s["trees"].data
        d["trees"]["data"] = {"found": [asdict(t) for t in tl.trees], "skipped": list(tl.skipped)}
    if s["web"].ok:
        d["web"]["data"] = web.evidence(s["web"].data)
    if "info" not in s:
        return d
    d["info"] = {"ok": s["info"].ok, "parts": s["info"].data, **({"why": s["info"].why}
                 if s["info"].why else {})}  # fmt: skip
    return d


def importers_doc(found, imp: dict[str, tuple[str, ...]]) -> dict[str, list[str]]:
    """Every managed tree -> its importing units, [] for none (decision 0058 r2)."""
    return {t.path: list(imp.get(t.path, ())) for t in found if t.managed}


def _values(s: dict[str, Section], hv: _hv_match.HvOutcome, notes: list[str]):
    """(proposal values, evidence, the document's importers or None when the trees or the
    services section failed)."""
    ok = {k: s[k].ok for k in s}
    found = s["trees"].data.trees if ok["trees"] and ok["services"] else ()
    svcs = s["services"].data.services if ok["services"] else ()
    imp = trees.importers(found, svcs)
    full = importers_doc(found, imp) if ok["trees"] and ok["services"] else None
    wb = s["web"].data if ok["web"] else None
    values = propose.host_values(found, imp, web=web.proposal(wb) if wb else None,
                                 hv_match=hv.value,
                                 os_name=s["os"].data.os if ok["os"] else None)  # fmt: skip
    ls = s["listeners"].data if ok["listeners"] else None
    full_ports = ls is not None and not ls.unattributed
    health = dict(wb.unit_health) if wb else {}
    for u in values.get("units", []):
        if u["name"] in health:
            u["health"] = [{"url": health.pop(u["name"])}]
        if full_ports and ls.ports.get(u["name"]):
            u["ports"] = list(ls.ports[u["name"]])
    notes += [f"{u}: health {url} from a vhost, but it imports no managed tree: not proposed"
              for u, url in sorted(health.items())]  # fmt: skip
    if values.get("units") and not full_ports:
        notes.append("unit ports not proposed: listeners were not all attributed")
    ev: dict[str, dict] = {}
    if "os" in values:
        ev["os"] = {"os-release": values["os"]}
    if "trees" in values:
        ev["trees"] = {"managed": [t.path for t in found if t.managed],
                       "not managed": {t.path: t.why for t in found if not t.managed},
                       "importers": {p: list(n) for p, n in imp.items()}}  # fmt: skip
    if "units" in values:
        ev["units"] = {"importers": {p: list(n) for p, n in imp.items()},
                       "health from vhosts": dict(wb.unit_health) if wb else {},
                       "ports by MainPID": {u: list(p) for u, p in ls.ports.items()}
                       if full_ports else {}}  # fmt: skip
    if "web" in values:
        ev["web"] = web.evidence(wb)
    if "hypervisor" in values:
        ev["hypervisor"] = hv.evidence or {}
    return values, ev, full


def _notes(s: dict[str, Section]) -> list[str]:
    out = [f"{k}: {s[k].why}" for k in s if s[k].why]
    if s["trees"].ok:
        out += [f"{t.path}: {t.why}" for t in s["trees"].data.trees if not t.managed]
    return out


def _finish(store: Store, host: Host, doc: dict, res: InventoryResult) -> InventoryResult:
    doc.update(outcome=res.outcome, proposals=res.proposal_ids, notes=res.notes)
    docs.add(store, host.id, doc)
    ledger(store, host.id, res)
    return res


def ledger(store: Store, host_id: str, res: InventoryResult) -> None:
    store.ledger_append(LEDGER_KIND, host_id, {"host": host_id, "outcome": res.outcome,
                        "proposals": res.proposal_ids, "notes_count": len(res.notes)})  # fmt: skip


def inventory_host(
    store: Store,
    cfg: Config | None,
    host: Host,
    runner: Runner,
    backends: dict[str, Backend],
    errors: dict[str, str] | None = None,
) -> InventoryResult:
    """`errors`: connection id -> why its backend could not be built (a note, never a stop).

    An unexpected error stores the document gathered so far with a section naming only the
    exception's type (no message, no traceback: decision 0044) and is did_not_run.
    """
    w = _Watch(runner, host.id)
    s: dict[str, Section] = {}
    doc: dict[str, Any] = {"host": host.id, "addr": host.addr}
    hv: _hv_match.HvOutcome | None = None
    try:
        _probe(w, s)
        if w.lost is None:
            hv = _hv_match.propose(host, w, backends, errors or {})
        if w.lost is not None:
            doc["sections"] = _sections(s, hv)
            res = InventoryResult("did_not_run", [], [f"unreachable: {w.lost}"])
            return _finish(store, host, doc, res)
        assert hv is not None
        notes = [*_notes(s), *hv.notes]
        values, ev, full = _values(s, hv, notes)
        ids = propose.write(store, cfg, host.id, values, ev, base=host)
        if full is not None:  # read by watch mode (decision 0058 r2)
            doc["importers"] = full
    except Exception as e:  # noqa: BLE001 - recorded by type only, then did_not_run
        why = f"inventory failed ({type(e).__name__})"
        doc["sections"] = {**_sections(s, hv), "inventory": {"ok": False, "why": why}}
        return _finish(store, host, doc, InventoryResult("did_not_run", [], [why]))
    doc["sections"] = _sections(s, hv)
    return _finish(store, host, doc, InventoryResult("passed", ids, notes))


def _sections(s: dict[str, Section], hv: _hv_match.HvOutcome | None) -> dict:
    try:
        d = _doc_sections(s)
    except Exception as e:  # noqa: BLE001 - a section that cannot be rendered is named only
        d = {"sections": {"ok": False, "why": f"not rendered ({type(e).__name__})"}}
    return d if hv is None else {**d, "hypervisor": hv.section}
