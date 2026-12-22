# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt in `run` (engine/run.py): the plan rows of one host and its apt changes.

`plan_apt` (inside the host lock, after the pip/npm plan): the index refresh, simulate and
classification of `apt.preview.apt_plan`, mapped to run rows (tree ``"apt"``, name the
package as apt printed it). `AptBusy` / `AptProbeFailed` (or any error) are one did_not_run
row for apt on the host. Candidates (auto, risky) are keyed for `mark_seen`; the admissible
ones go into the host's ONE `place()` call (ruling R2), so a risky row shares the
one-disruptive-change-per-run cap with pip/npm restarts (decisions 0029, 0030):
- auto: admissible, not disruptive; all of them are ONE change (one `change_apt` row);
- risky (0036): admissible and disruptive only with a rollback copy (0028) and either
  `hypervisor.pre_risky: "none"` or a net that can be taken (0048, `_run_net`); otherwise
  needs_you with why (did_not_run when the hypervisor or its credentials cannot be read).
  A risky change set (`AptRow.group`, rows apt upgrades together, C1) is ONE row (names
  space-joined) and ONE slot, and every member needs a rollback copy;
- reboot_work (0035), refused (excluded, origin switched off), needs_you (held back, new or
  removed packages, a change set pulling in a non-candidate: pulls_in), wait (phased
  update): final rows.
An open needs-human result on (host, "apt") makes the candidates needs_human (0023).
A package hold (decision 0081 r4, tree "apt", install mode only: in watch mode
unattended-upgrades installs and a package hold cannot stop it) is handed to the plan as a
config exclusion, so no simulated change set contains it; held reboot work is taken out of
the plan too; each held row is `held_upstream` with the hold's why.
apt plans at most every 3 h per host (I4), and once per deploy-window opening (R3).

Who installs (decision 0080 r1, r3): after the cadence gate and before the plan, the mode is
read (`AptFns.mode`, `apt.mode.read_mode`); install mode needs `watch is False` exactly, any
other value is watch (M1, `install_mode`); `apt.enabled: false` forces watch mode (never install mode, whatever the read says; R12: the
read still tells whether unattended-upgrades is on, else security rows are needs_you). A mode that cannot be read is one did_not_run row (0021): no index refresh, no plan,
never install mode. In WATCH mode the plan runs as above without rollback copies
(`fetch_copies=False`, so the index refresh is its only write), then nothing is admissible: auto, risky and reboot_work candidates are `apt_watch`
rows (whys: unattended-upgrades will install this / the fixed regular why), so
nothing reaches `place()`, the apply or the rollback, `_risky` (hypervisor, nets) is never
read, an open needs-human result changes nothing (ruling R8), and the reboot plan is handed
no packages (ruling R7: it would install them; `HostPlan.apt_mode`). refused, wait and
needs_you rows map as in install mode, which is unchanged. In both modes `label_rows`
(ruling R9) puts each package row's label at the front of its why, after every status
rewrite (`_run_host`), so the stored summary keeps it.

The changes themselves (the apply_now batch, then the window row): `_run_apt_change`.
"""

from __future__ import annotations

import glob
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta

from autohotfix.apt.apply import apply_apt
from autohotfix.apt.mode import AptMode, AptModeUnknown, read_mode
from autohotfix.apt.preview import AptPlan, AptRow, apt_plan
from autohotfix.apt.probe import AptBusy, AptProbeFailed
from autohotfix.apt.rollback import rollback_apt
from autohotfix.apt.sources import installed_sources
from autohotfix.config.model import Config, Host
from autohotfix.config.window import next_window_start, window_opened
from autohotfix.engine import _run_apt_cve
from autohotfix.engine._run_change import RunState
from autohotfix.engine._run_net import net_plan_for
from autohotfix.engine.schedule import RowPlan, Status
from autohotfix.inventory.probes import os_facts
from autohotfix.lanes.result import LaneResult, RollbackResult
from autohotfix.pickup.run import PickupResult, run_pickup
from autohotfix.state import bad_releases, pkg_holds
from autohotfix.state.apt_seen import overdue, touch
from autohotfix.state.needs_human import open_needs_human
from autohotfix.state.store import RUN_SUMMARY, Store

APT = "apt"
BUSY = "apt is busy (another package manager is running)"
NO_NET = "risky apt change needs a safety net; set hypervisor.pre_risky"
BUSY_WINDOW = timedelta(hours=24)  # decision 0080 r4: the third busy plan in 24 h alerts
CADENCE_WHY = "apt runs every 3 h and once per deploy window"  # `_cadence`'s wait row
EVERY = timedelta(hours=3)  # spec section 7: apt every 3 h (stale detection stays hourly)
REFRESH = "apt_index_refresh"
STALE_INDEX = "apt index not fully refreshed, updates may be missing: "
MODE_ROW = "apt_mode"  # a mode change since the last read; `notify` announces it (0080 r1)
# decision 0080 r1, r3: fixed strings
MODE_UNKNOWN = "could not tell whether unattended-upgrades is on"
CONFIG_OFF = "apt installs off in config"
WATCH_WHY = "unattended-upgrades will install this"
OVERDUE_WHY = ("unattended-upgrades has not installed this (held back, filtered by its origins, "
               "or failing); see its log")  # fmt: skip
REGULAR_WHY = "regular update; unattended-upgrades on this host is not set to install it"
_LABEL = {"security": "security update", "regular": "regular update",
          "unknown": "security update (unconfirmed)"}  # fmt: skip
_LABELS = tuple(f"{v}; " for v in _LABEL.values())
_REGULAR_TAIL = REGULAR_WHY.removeprefix("regular update; ")
_WATCHED = ("auto", "risky", "reboot_work")  # would-be installs; reboot_work: ruling R7


@dataclass(frozen=True)
class AptFns:
    """The apt functions `run` calls (`RunCtx.apt`); tests inject fakes."""

    plan: Callable[..., AptPlan] = apt_plan
    apply: Callable[..., LaneResult] = apply_apt
    rollback: Callable[..., RollbackResult] = rollback_apt
    pickup: Callable[..., PickupResult] = run_pickup  # the unit verify of a risky change (I1)
    mode: Callable[..., AptMode] = read_mode  # who installs (decision 0080 r1)
    os: Callable = os_facts  # the OS release: the OSV ecosystem (decision 0064 amended)
    sources: Callable = installed_sources  # installed source packages (decision 0064 amended)


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _host_row(host: str, status: Status, why: str) -> RowPlan:
    return RowPlan(host, APT, "", None, None, status, why, None)


def _row(host: str, a: AptRow, status: Status, why: str) -> RowPlan:
    return RowPlan(host, APT, a.up.qualified, a.up.old or None, a.up.new or None, status, why,
                   None)  # fmt: skip


def _set_row(host: str, members: list[AptRow], status: Status, why: str) -> RowPlan:
    """One row for a change set (C1): the names, installed and target versions space-joined."""
    if len(members) == 1:
        return _row(host, members[0], status, why)
    return RowPlan(host, APT, " ".join(a.up.qualified for a in members),
                   " ".join(a.up.old for a in members), " ".join(a.up.new for a in members),
                   status, why, None)  # fmt: skip


def _risky(ctx, cfg: Config, host: Host, runner, hp, members: list[AptRow], store: Store):
    """(apply_in_window, why) when risky work may be automatic, else (needs_you or
    did_not_run, why). A net (0048) is planned once per host pass (`_run_net`)."""
    hv = host.hypervisor
    why = "; ".join(dict.fromkeys(a.why for a in members))[:300]
    if hv is None:
        return "needs_you", f"{why}; {NO_NET} (decision 0036)"
    if bare := [a.up.qualified for a in members if not a.rollback_deb]:
        return "needs_you", (f"{why}; no way back without a rollback copy of "
                             f"{', '.join(bare)} (decision 0028)")  # fmt: skip
    if hv.pre_risky != "none":
        net = net_plan_for(ctx, cfg, host, runner, hp, store)
        if isinstance(net, tuple):
            return net[0], f"{why}; {net[1]}"
        if not net.ok:
            return "needs_you", f"{why}; safety net {net.kind}: {net.why} (decision 0048)"
    return "apply_in_window", why


def last_refresh(store: Store, host_id: str) -> datetime | None:
    """The run time of the host's last recorded index refresh (its payload ``at``, else the
    row's own time), or None when there is none. A refresh that kept an old index (step not ok)
    does not count, so the next run tries again. Raises when it cannot be read."""
    for row in reversed(store.ledger(host_id)):
        if row.kind == REFRESH and (row.payload.get("step") or {}).get("ok") is not False:
            at = datetime.fromisoformat(row.payload.get("at") or row.at)
            if at.tzinfo is None:
                raise ValueError(f"{REFRESH} row {row.id}: time without a zone")
            return at
    return None


def _cadence(store: Store, host: Host, now: datetime) -> RowPlan | None:
    """A row when apt must not plan this run (I4), else None. R3: inside a deploy window
    with no index refresh since it opened, apt plans whatever the 3 h say, so a window
    shorter than 3 h still gets a (risky) plan once per opening. Fails closed."""
    try:
        last = last_refresh(store, host.id)
        opened = window_opened(host.windows, "deploy", now)
        nxt_window = next_window_start(host.windows, "deploy", now)
    except Exception as e:  # noqa: BLE001 - cannot tell when apt last ran: do not plan
        return _host_row(host.id, "did_not_run", f"cannot read the last apt index refresh: "
                         f"{_exc(e)} (decision 0021)")  # fmt: skip
    if last is None or now >= last + EVERY or (opened is not None and last < opened):
        return None
    nxt = last + EVERY
    if nxt_window is not None and nxt_window < nxt:  # the next opening plans (R3)
        nxt = nxt_window
    why = (f"apt runs every 3 h and once per deploy window; last index refresh "
           f"{last.astimezone(UTC).isoformat(timespec='seconds')}")  # fmt: skip
    when = nxt.astimezone(UTC).isoformat(timespec="seconds")
    return RowPlan(host.id, APT, "", None, None, "wait", why, when)


def _apt_rows(summary_payload: dict, host_id: str) -> list[dict]:
    """The host's apt rows of one stored run summary; raises on a summary of the wrong shape."""
    rows = summary_payload["rows"]
    return [x for x in rows if x["host"] == host_id and x["tree"] == APT]


def _is_cadence(x: dict) -> bool:
    """The `wait` row `_cadence` writes: apt did not try this run, so it is no attempt."""
    return x["status"] == "wait" and not x["name"] and str(x["why"]).startswith(CADENCE_WHY)


def _is_busy(x: dict) -> bool:
    """A busy plan's row: the quiet `apt_busy`, or the `did_not_run` it escalates to (same why)."""
    return x["status"] == "apt_busy" or (x["status"] == "did_not_run" and x["why"] == BUSY)


def busy_status(store: Store, host_id: str, now: datetime) -> Status:
    """Decision 0080 r4: a busy dpkg (usually unattended-upgrades or apt-daily at work) is
    `apt_busy`, a quiet skip, the first time. It is `did_not_run` (so it alerts, 0021) when the
    host's previous apt attempt (the newest summary with an apt row of the host other than the
    cadence `wait`) was `apt_busy` too, or when two `apt_busy` rows of the host already sit in
    the summaries of the last 24 h (this one is the third). Both count the escalated
    `did_not_run` busy rows too, so a stuck dpkg stays did_not_run on every later plan. A
    different did_not_run (a probe failure, say) between two busy plans is the previous attempt
    and resets the streak; the 24 h tally still counts. A ledger that cannot be read
    fails toward alerting."""
    try:
        busy_24h = 0
        previous: bool | None = None  # the previous attempt was busy?
        for r in _summaries(store):
            rows = _apt_rows(r.payload, host_id)
            was_busy = any(_is_busy(x) for x in rows)
            if previous is None and any(not _is_cadence(x) for x in rows):
                previous = was_busy
            at = datetime.fromisoformat(r.at)
            if at.tzinfo is None:
                at = at.replace(tzinfo=UTC)
            if now - at > BUSY_WINDOW:
                break
            busy_24h += was_busy
        if previous or busy_24h >= 2:
            return "did_not_run"
        return "apt_busy"
    except Exception:  # noqa: BLE001 - cannot tell how often it was busy: alert, never quiet
        return "did_not_run"


def _summaries(store: Store, page: int = 32):
    """Every kept run summary, newest first, a page at a time (the walk stops early)."""
    rows = store.ledger_newest(RUN_SUMMARY, page)
    while rows:
        yield from rows
        if len(rows) < page:
            return
        rows = store.ledger_newest(RUN_SUMMARY, page, before=rows[-1].id)


def _mode(ctx, host: Host, runner) -> AptMode | RowPlan:
    """The host's mode, or its did_not_run row (decision 0080 r1, 0021). Config off forces
    watch mode and reads nothing."""
    if not host.apt.enabled:  # R12: read-only, only to tell who ELSE installs; never install mode
        forced = AptMode(True, CONFIG_OFF, None, None)
        try:
            read = ctx.apt.mode(runner)
        except Exception:  # noqa: BLE001 - unknown on a config-off host: nothing can install
            return forced
        if isinstance(read, AptMode) and read.watch:
            return read  # unattended-upgrades is on: a normal watch host
        return forced
    try:
        mode = ctx.apt.mode(runner)
    except AptModeUnknown as e:
        reason = e.reason
    except Exception as e:  # noqa: BLE001 - an unknown answer is never install mode
        reason = _exc(e)
    else:
        if isinstance(mode, AptMode):
            return mode
        reason = f"unexpected answer {type(mode).__name__}"
    return _host_row(host.id, "did_not_run", f"{MODE_UNKNOWN}: {reason} (decision 0021)"[:300])


def _note_mode(store: Store, host: Host, mode: AptMode) -> None:
    """Append an `apt_mode` row `{host, watch, why}` for a REAL read that differs from the
    host's newest `apt_mode` row, or when there is none (decision 0080 r1). A forced
    config-off mode is no read and writes nothing. Best effort: a ledger that cannot be read
    or written never stops planning; the next pass compares again and retries."""
    if _config_off(mode):
        return
    try:
        rows = store.ledger(host.id, kinds=(MODE_ROW,))
        last = (
            rows[-1].payload.get("watch") if rows and isinstance(rows[-1].payload, dict) else None
        )
        if rows and last is mode.watch:
            return
        why = mode.why.replace("/", " ")[:200]  # a why never carries a path
        store.ledger_append(MODE_ROW, host.id, {"host": host.id, "watch": mode.watch, "why": why})
    except Exception:  # noqa: BLE001, S110 - best effort, see above
        pass


def install_mode(mode: AptMode | None) -> bool:
    """True only for a mode whose `watch` is exactly False (M1: fails closed). None, True or
    any other value (a fake, a future type) is watch mode: nothing is installed."""
    return mode is not None and mode.watch is False


def _config_off(mode: AptMode) -> bool:
    """True for the forced watch mode of an `apt.enabled: false` host whose unattended-upgrades
    is off or unknown (R12); an on host returns the real read, whose why differs."""
    return mode.why == CONFIG_OFF


def _watch_why(mode: AptMode, a: AptRow) -> str:
    """decision 0080 r3: who (does not) install it; `label_rows` puts the label in front."""
    if _config_off(mode):
        return CONFIG_OFF
    return _REGULAR_TAIL if a.security == "regular" else WATCH_WHY


def _label_of(names: list[str], seen: dict[str, str]) -> str:
    """A change set is security when any member is, else unconfirmed when any member's label
    is unknown, else regular (fail toward telling)."""
    got = {seen.get(n, "unknown") for n in names}
    for k in ("security", "unknown"):
        if k in got:
            return _LABEL[k]
    return _LABEL["regular"]


def label_rows(apt: AptPlan | None, rows: list[RowPlan]) -> list[RowPlan]:
    """Ruling R9 (decision 0080 r2): every apt PACKAGE row of the host's finished rows, in
    both modes, starts its why with its label (`security update; `, `regular update; `,
    `security update (unconfirmed); `), so a stored summary row keeps it whatever status
    `place()` or a change gave it. Host-level rows (no name) get none. Idempotent."""
    if apt is None:
        return rows
    seen = {a.up.qualified: a.security for a in apt.rows}
    out = []
    for r in rows:
        if r.tree == APT and r.name and not r.why.startswith((*_LABELS, _run_apt_cve.PREFIX)):
            r = replace(r, why=f"{_label_of(r.name.split(), seen)}; {r.why}")
        out.append(r)
    return out


def _final(host: str, a: AptRow) -> RowPlan:
    """The rows that are never a change: the same in both modes (reboot_work only in
    install mode)."""
    if a.status == "reboot_work":
        return _row(host, a, "reboot_work", f"{a.why} (decision 0035)")
    if a.status in ("excluded", "origin_off"):
        return _row(host, a, "refused", a.why)
    if a.status == "deferred":
        return _row(host, a, "wait", "phased update not offered to this host yet")
    return _row(host, a, "needs_you", a.why)  # held_back, new, pulls_in: a person decides


def _promote(
    store: Store, host: Host, plan: AptPlan, rows: list[RowPlan], mode: AptMode, now: datetime
) -> list[RowPlan]:
    """Decision 0080 r3: a watch row of a security (or unconfirmed) update that
    unattended-upgrades has had its chance at and not installed is `needs_you`. Called once
    per completed watch plan: `touch` also prunes pairs no longer pending. Regular rows
    never become overdue. `label_rows` adds the label to the bare overdue why later.
    R12: on an `apt.enabled: false` host whose unattended-upgrades is off or unknown (the
    forced mode) nothing will ever install a security row, so it is `needs_you` with the
    config-off why at once, and nothing is recorded; with unattended-upgrades on the host is
    an ordinary watch host. R13: a store error is the caller's did_not_run."""
    if _config_off(mode):
        return [replace(r, status="needs_you") if r.status == "apt_watch" and a.security != "regular"
                else r for r, a in zip(rows, plan.rows, strict=True)]  # fmt: skip
    watched = [(r, a) for r, a in zip(rows, plan.rows, strict=True) if r.status == "apt_watch"]
    first = touch(store, host.id, [(r.name, r.target or "") for r, _ in watched], now)
    promoted = {
        r.name: replace(r, status="needs_you", why=OVERDUE_WHY)
        for r, a in watched
        if a.security != "regular" and overdue(first[(r.name, r.target or "")], mode, now)
    }
    return [promoted.get(r.name, r) if r.status == "apt_watch" else r for r in rows]


def _apt_holds(ctx, host_id: str) -> dict[str, pkg_holds.PkgHold] | None:
    """The host's open apt package holds by (normalized) package name (decision 0081 r4);
    None when the run read none (`ctx.pkg_holds` None)."""
    holds: Mapping | None = ctx.pkg_holds
    if holds is None:
        return None
    return {pkg_holds.normalize("apt", k[2]): h for k, h in holds.items()
            if k[0] == host_id and k[1] == pkg_holds.APT_TREE}  # fmt: skip


def _excluding(host: Host, held: dict) -> Host:
    """The host as the plan sees it: every held package excluded like a config exclusion, so
    `apt_plan` never simulates a change set containing it (decision 0081 r4). An arch-qualified
    hold (`name:arch`) excludes the bare name: apt.classify matches bare names (fails toward
    holding)."""
    if not held:
        return host
    extra = sorted({glob.escape(n.partition(":")[0]) for n in held})
    return replace(host, apt=replace(host.apt, exclude=(*host.apt.exclude, *extra)))


def _why(h) -> str:
    """The why of a package hold (0081 r4) or of a bad release (0082) on an apt row."""
    return bad_releases.why(h) if isinstance(h, bad_releases.BadRelease) else pkg_holds.why(h)


def _bad_rows(ctx, plan: AptPlan, held: dict) -> dict[str, bad_releases.BadRelease]:
    """Decision 0082: each candidate the plan would install whose exact new version is a bad
    release, by its (normalized) qualified name, unless a package hold already has it. They
    are excluded like held packages (a second plan), so no change set contains them."""
    out = {}
    for a in plan.rows:
        if a.status not in _BAD_STATUSES or _hold_of(a, held) is not None:
            continue
        if (b := bad_releases.held(ctx.bad_releases, "apt", a.up.qualified, a.up.new)) is not None:
            out[pkg_holds.normalize("apt", a.up.qualified)] = b
    return out


# the plan statuses that may install a package: a bad release among them is excluded (0082)
_BAD_STATUSES = frozenset({"auto", "risky", "reboot_work", "pulls_in"})


def _hold_of(a: AptRow, held: dict) -> pkg_holds.PkgHold | None:
    for k in (a.up.qualified.lower(), a.up.name.lower()):
        if k in held:
            return held[k]
    return next((h for k, h in held.items() if k.partition(":")[0] == a.up.name.lower()), None)


def _held_out(plan: AptPlan, held: dict) -> AptPlan | str:
    """Held reboot work (classified before any exclusion, apt.classify) becomes `excluded` with
    the hold's why, so neither the changes nor the reboot phase install it. A held package the
    plan still offers as a candidate means the exclusion did not take: the why of a did_not_run
    (never install what may be part of a held change set)."""
    if not held:
        return plan
    out = []
    for a in plan.rows:
        h = _hold_of(a, held)
        if h is not None and a.status in ("auto", "risky"):
            return f"apt plan did not exclude the package-held {a.up.qualified} (decision 0081)"
        if h is not None and a.status == "reboot_work":
            a = replace(a, status="excluded", why=_why(h))
        out.append(a)
    return replace(plan, rows=tuple(out))


def plan_apt(
    ctx, cfg: Config, host: Host, store: Store, st: RunState, runner, now: datetime, hp
) -> tuple[list[RowPlan], list[tuple[RowPlan, bool]], AptPlan | None, AptMode | None]:
    """(final rows, admissible (row, disruptive) pairs for `place`, the plan or None, the
    mode or None). The mode is returned whenever it was read (or forced: config off), also
    when the plan itself then failed (ruling R30: `_run_reboot_plan.read_need` blocks a reboot
    on a failed apt plan only when the host is not known to be in watch mode); it is None
    when the run stopped before the mode read (needs-human read, cadence, unknown mode).
    Install mode needs `mode.watch is False`; any other value is watch (fails closed)."""
    try:
        nh = [n for n in open_needs_human(store) if n.host == host.id and n.tree == APT]
    except Exception as e:  # noqa: BLE001 - cannot prove nothing is open: no more writes
        st.stop = ("did_not_run", f"cannot read the needs-human list: {_exc(e)}")
        return [_host_row(host.id, *st.stop)], [], None, None
    if (gated := _cadence(store, host, now)) is not None:
        return [gated], [], None, None
    mode = _mode(ctx, host, runner)
    if isinstance(mode, RowPlan):  # never the index refresh on an unknown mode
        return [mode], [], None, None
    _note_mode(store, host, mode)
    watch = not install_mode(mode)
    held = {} if watch else _apt_holds(ctx, host.id)  # watch: unattended-upgrades installs
    if held is None:  # decision 0021: never "nothing is held"; nothing is refreshed either
        return [_host_row(host.id, "did_not_run", pkg_holds.NOT_READ)], [], None, mode
    if not watch and ctx.bad_releases is None:  # decision 0082, the same
        return [_host_row(host.id, "did_not_run", bad_releases.NOT_READ)], [], None, mode
    try:  # watch mode: no rollback copies, the index refresh is the only write (0080 r3)
        plan: AptPlan = ctx.apt.plan(runner, _excluding(host, held), fetch_copies=not watch)
        if not watch and (bad := _bad_rows(ctx, plan, held)):  # 0082: excluded, planned again
            held = held | bad
            plan = ctx.apt.plan(runner, _excluding(host, held), fetch_copies=True)
    except AptBusy:
        return [_host_row(host.id, busy_status(store, host.id, now), BUSY)], [], None, mode
    except AptProbeFailed as e:
        why = f"apt probe failed: {e.reason}"
        return [_host_row(host.id, "did_not_run", why)], [], None, mode
    except Exception as e:  # noqa: BLE001 - a read that did not complete: did_not_run
        return [_host_row(host.id, "did_not_run", f"apt plan failed: {_exc(e)}")], [], None, mode
    plan = _held_out(plan, held)
    if isinstance(plan, str):
        return [_host_row(host.id, "did_not_run", plan)], [], None, mode
    if watch:  # decision 0080 r3: nothing admissible, no net read, no needs_human (R8)
        rows = [_row(host.id, a, "apt_watch", _watch_why(mode, a)) if a.status in _WATCHED
                else _final(host.id, a) for a in plan.rows]  # fmt: skip
        try:
            rows = _promote(store, host, plan, rows, mode, now)
        except Exception as e:  # noqa: BLE001 - R13: the other lanes still plan
            why = f"cannot record first-seen: {_exc(e)}"
            return [_host_row(host.id, "did_not_run", why)], [], None, mode
        return rows, [], plan, mode
    blocked = (
        f"open needs-human result {nh[-1].tag} since {nh[-1].at}: ack it first (decision 0023)"
        if nh
        else None
    )
    rows: list[RowPlan] = []
    admissible: list[tuple[RowPlan, bool]] = []
    by_tok = {a.up.qualified: a for a in plan.rows}
    done: set[tuple[str, ...]] = set()
    for a in plan.rows:
        if a.status == "excluded" and (h := _hold_of(a, held)) is not None:
            rows.append(_row(host.id, a, "held_upstream", _why(h)))
        elif a.status in ("auto", "risky") and blocked:
            rows.append(_row(host.id, a, "needs_human", blocked))
        elif a.status == "auto":
            admissible.append((_row(host.id, a, "apply_now", "no restart needed"), False))
        elif a.status == "risky":  # a change set (C1) is ONE row and ONE disruptive slot
            if a.group:
                if a.group in done:
                    continue
                done.add(a.group)
            members = [by_tok[t] for t in a.group] if a.group else [a]
            status, why = _risky(ctx, cfg, host, runner, hp, members, store)
            if status == "apply_in_window":
                admissible.append((_set_row(host.id, members, status, why), True))
            else:
                rows.append(_set_row(host.id, members, status, why))
        else:
            rows.append(_final(host.id, a))
    return rows, admissible, plan, mode


def plan_into(ctx, cfg: Config, host: Host, store: Store, st: RunState, runner, now, plan):
    """Add the host's apt rows to its `HostPlan` (`_run_host._locked`, before `place`). A
    host with `apt.enabled: false` is planned too, in watch mode (decision 0080 r1)."""
    if plan.failed:  # the host's state is suspect: not even the index refresh (0015)
        why = "not read: an earlier preview on this host changed the target (decision 0015)"
        plan.rows.append(_host_row(host.id, "did_not_run", why))
        plan.carry_trees.add(APT)
        return
    rows, admissible, plan.apt, plan.apt_mode = plan_apt(ctx, cfg, host, store, st, runner,
                                                         now, plan)  # fmt: skip
    plan.rows += rows
    if plan.apt is not None and not plan.apt.refreshed.ok:  # what it lists still installs
        plan.rows.append(_host_row(host.id, "did_not_run", STALE_INDEX + plan.apt.refreshed.detail))
    plan.admissible += admissible
    if plan.apt is None:  # did not run: keep the waiting-since of every apt key (0030)
        plan.carry_trees.add(APT)
        return
    cands = [r for r in rows if r.status in ("needs_human", "held_upstream")]
    cands += [r for r, _ in admissible]
    plan.carry_keys |= {(host.id, APT, r.name) for r in rows if r.status == "did_not_run"}
    plan.keys += [(host.id, APT, r.name) for r in cands]
    _run_apt_cve.check(ctx, host, runner, plan)  # decision 0064 amended: both modes
    step = asdict(plan.apt.refreshed)
    at = now.astimezone(UTC).isoformat(timespec="seconds")  # the cadence clock (I4)
    plan.evidence.append((REFRESH, {"tree": APT, "step": step, "at": at,
                                    "pve_node": plan.apt.pve_node}))  # fmt: skip


def apt_groups(placed: list[RowPlan]) -> list[list[RowPlan]]:
    """The apt changes in run order: the apply_now batch (one change), then the window row."""
    now_rows = [r for r in placed if r.tree == APT and r.status == "apply_now"]
    window = [[r] for r in placed if r.tree == APT and r.status == "apply_in_window"]
    return ([now_rows] if now_rows else []) + window
