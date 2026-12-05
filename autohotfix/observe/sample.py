# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One observe pass over every host in the live config (decision 0056 r1, r2, r5, r7, r8).

- Every host, approved or not, in host-id order. A paused (0033) or held (0026) host, or one
  already sampled in this 5-minute slot, is skipped and nothing is sent to it.
- At most 8 hosts are read at once and each remote call is capped at 20 s. The worker threads
  only read from hosts and return what they read; every store read and write happens on the
  calling thread (the sqlite connection is not shared across threads).
- A host's instant is taken once, as its sampling starts: it is the slot, the end of the jobs
  interval and ``Sample.at``.
- With no previous sample, or one more than 15 minutes old, the access-log counts and job
  starts are not counted (no interval to count over) and jobs are not read; the log cursors
  are still stored. A failed log read CLEARS the stored cursors (Ruling H): the next good read
  sees every file as first-seen and counts nothing, so a long interval's lines never land in
  one sample or the wrong hour.
- Every write is a compare-and-set on the ``last_at`` the pass read: when an overlapping pass
  recorded the host first, this one writes nothing and the host is skipped ("another pass
  recorded this host"), so no slot or log line folds twice.
- A host that cannot be reached is did_not_run: nothing is folded and ``last_error`` is set.
  The first failure after a good sample writes ``observe_failed``, the first good sample
  after a failure ``observe_recovered``. Errors and ledger payloads are fixed strings: no
  command output, address, user name or URL ever reaches them (0044, 0056 r3).
- Host status (0079 r1, r4): each read host also gets ONE ``hoststat`` script call, after the
  other reads and through the same guard. Its row is written on this thread, after (never
  inside) the observation's compare-and-set, and the two are independent: a failed host-status
  read never changes the observation result, and a failed observation still stores a good
  host-status read. A host that is lost, paused, held, has no key or no runner gets a failed
  host-status row with that reason; a host skipped for its slot or by another pass gets none.
  A host-status write that raises is reported on stderr by host id and error type only; the
  pass goes on and the next one retries.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from autohotfix.config.model import Config, Host
from autohotfix.inventory.probes import Section, fail
from autohotfix.observe import Sample, hoststat, jobs, logs, probes
from autohotfix.state import hoststat as hstat
from autohotfix.state import observe
from autohotfix.state.controls import paused
from autohotfix.state.holds import open_holds
from autohotfix.state.observe import HostObs
from autohotfix.state.store import Store
from autohotfix.target.keys import key_for
from autohotfix.target.runner import Runner, TargetUnreachable

MAX_WORKERS = 8  # 0056 r8
GAP = timedelta(minutes=15)  # 0056 r5: bounds the job window
COUNT_GAP = timedelta(minutes=7, seconds=30)  # 0056 r5: one slot plus half bounds request counts
FAILED, RECOVERED = "observe_failed", "observe_recovered"
HELD = "host held (decision 0026)"
SAME_SLOT = "already sampled in this slot"
OTHER_PASS = "another pass recorded this host"
STAT_PAUSED, STAT_HELD = "paused", "held"  # 0079 r4: fixed words, no pause text or user name

Cursors = dict[str, tuple[int, int]]


@dataclass(frozen=True)
class HostSample:
    host_id: str
    outcome: str  # "sampled" | "skipped" | "did_not_run"
    why: str


@dataclass(frozen=True)
class _Read:
    """What a worker read: a Sample and the cursors to store, or a fixed error class; and the
    host-status read (``None`` when it was never attempted)."""

    slot: int
    at: datetime
    sample: Sample | None = None
    cursors: Cursors | None = None
    error: str | None = None
    stat: Section | None = None


class _Guard:
    """Caps every call's timeout; after the first TargetUnreachable nothing more is sent."""

    def __init__(self, runner: Runner, host_id: str, timeout: float) -> None:
        self._runner, self._id, self._timeout = runner, host_id, timeout
        self.lost = False

    def run(self, argv: list[str], **kw: Any):
        if self.lost:
            raise TargetUnreachable(self._id, "not sent: the host was lost earlier")
        kw["timeout"] = min(float(kw.get("timeout", self._timeout)), self._timeout)
        try:
            return self._runner.run(argv, **kw)
        except TargetUnreachable:
            self.lost = True
            raise


def _counted(prev: HostObs | None, now: datetime, gap: timedelta = GAP) -> bool:
    """Ruling B / 0056 r5: counts need a previous good sample at most ``gap`` old."""
    if prev is None or prev.last_at is None:
        return False
    return timedelta(0) < now - prev.last_at <= gap


def _read(
    host: Host,
    runner: Runner,
    prev: HostObs | None,
    stored: Cursors,
    clock: Callable[[], datetime],
    timeout: float,
) -> _Read:
    """Worker thread: reads the host only; never touches the store."""
    now = clock()
    slot = observe.slot_of(now)
    w = _Guard(runner, host.id, timeout)
    load = probes.load(w)
    conns = probes.connections(w)
    sess = probes.sessions(w)
    reqs, new_cursors = logs.count(w, stored)
    # Ruling H: cursors cleared by a failed read make every file first-seen: no count then
    counted = _counted(prev, now, COUNT_GAP) and not (reqs.ok and new_cursors and not stored)
    timed = _counted(prev, now)
    job = jobs.read(w, prev.last_at, now) if timed and prev and prev.last_at else None
    lost = w.lost  # before the host-status read: its own loss never fails the observation
    try:
        stat = hoststat.read(w)
    except Exception as e:  # noqa: BLE001 - by type only, never the message
        stat = fail(f"read failed ({type(e).__name__})")
    if lost:
        return _Read(slot, now, error="unreachable", stat=fail("unreachable"))
    failed = {"load": load, "conns": conns, "sessions": sess, "requests": reqs}
    if job is not None:
        failed["jobs"] = job
    missing = tuple(sorted(k for k, s in failed.items() if not s.ok))
    jd = job.data if job is not None and job.ok else None
    smp = Sample(
        host_id=host.id,
        at=now,
        load_per_core=load.data if load.ok else None,
        conns=conns.data if conns.ok else None,
        sessions=sess.data if sess.ok else None,
        requests=reqs.data if reqs.ok and counted else None,
        job_starts=jd[0] if jd else None,
        job_seconds=jd[1] if jd else None,
        missing=missing,
    )
    # Ruling H: a failed log read clears the cursors, so its interval is never counted later
    return _Read(slot, now, smp, new_cursors if reqs.ok else {}, stat=stat)


def _expect(prev: HostObs | None) -> tuple[datetime | None, datetime | None]:
    return (None, None) if prev is None else (prev.last_at, prev.last_try_at)


def _failed(store: Store, host_id: str, prev: HostObs | None, at: datetime, why: str) -> bool:
    """False: another pass recorded the host since `prev` was read; nothing was written."""
    first = prev is None or prev.last_error is None
    row = (FAILED, {"host": host_id, "reason": why}) if first else None
    return observe.record_error(store, host_id, at, why, expect=_expect(prev), ledger=row)


def _write_stat(store: Store, host_id: str, at: datetime, stat: Section | str) -> None:
    """Host status (0079 r4/r5): a good Section, else a failure with its why. Its own
    transaction; an error is reported by type only and never stops the pass."""
    try:
        if isinstance(stat, Section) and stat.ok:
            hstat.record(store, host_id, at, stat.data)
        else:
            why = stat if isinstance(stat, str) else (stat.why or "sample failed")
            hstat.record_failure(store, host_id, at, why)
    except Exception as e:  # noqa: BLE001 - by type only, never the message
        sys.stderr.write(f"autohotfix: {host_id}: host status not stored ({type(e).__name__})\n")


def _store(store: Store, host: Host, prev: HostObs | None, got: _Read) -> HostSample:
    """Host state and its transition ledger row commit together (0056 r7); the compare-and-set
    on (last_at, last_try_at) means an overlapping pass that recorded first wins. The host
    status is written after it, never inside it, and only when this pass recorded the host."""
    if got.error is not None or got.sample is None:
        why = got.error or "sample failed"
        if not _failed(store, host.id, prev, got.at, why):
            return HostSample(host.id, "skipped", OTHER_PASS)
        _write_stat(store, host.id, got.at, got.stat if got.stat is not None else why)
        return HostSample(host.id, "did_not_run", why)
    back = prev is not None and prev.last_error is not None
    row = (RECOVERED, {"host": host.id}) if back else None
    if not observe.record(
        store, got.sample, got.slot, got.cursors or {}, expect=_expect(prev), ledger=row
    ):
        return HostSample(host.id, "skipped", OTHER_PASS)
    _write_stat(store, host.id, got.at, got.stat if got.stat is not None else "sample failed")
    miss = got.sample.missing
    return HostSample(host.id, "sampled", f"missing: {', '.join(miss)}" if miss else "")


def sample_all(
    cfg: Config,
    store: Store,
    make_runner: Callable[[Host, Path], Runner],
    keys: tuple[Path | None, Path | None],
    now: Callable[[], datetime] | datetime,
    *,
    workers: int = MAX_WORKERS,
    timeout: float = 20.0,
) -> list[HostSample]:
    """Sample every host once; ``now`` is the clock (a callable) or a fixed instant.

    ``keys`` is ``(key, keys_dir)``, as ``target.keys.key_for`` takes them.
    """
    clock: Callable[[], datetime] = (  # type: ignore[assignment,return-value]
        now if callable(now) else (lambda: now)
    )
    pass_at = clock()  # the gate checks; each host's own instant is taken as it is read
    holds = open_holds(store)
    done: dict[str, HostSample] = {}
    queued: list[tuple[Host, HostObs | None, Runner, Cursors]] = []
    for host in sorted(cfg.hosts, key=lambda h: h.id):
        why = paused(cfg, store, host.id, pass_at)
        stat_why = STAT_PAUSED if why else ""
        if not why and host.id in holds:
            why, stat_why = HELD, STAT_HELD
        prev = observe.host_state(store, host.id)
        if not why and prev is not None and prev.last_slot == observe.slot_of(pass_at):
            why = SAME_SLOT  # nothing written: the slot's own read already stored it
        if why:
            done[host.id] = HostSample(host.id, "skipped", why)
            if stat_why:
                _write_stat(store, host.id, pass_at, stat_why)
            continue
        try:
            runner = make_runner(host, key_for(host, keys[0], keys[1]))
        except TargetUnreachable:
            why = "no key"
        except Exception as e:  # noqa: BLE001 - recorded by type only
            why = f"runner could not be built ({type(e).__name__})"
        if why:
            ok = _failed(store, host.id, prev, pass_at, why)
            done[host.id] = HostSample(
                host.id, *(("did_not_run", why) if ok else ("skipped", OTHER_PASS))
            )
            if ok:
                _write_stat(store, host.id, pass_at, why)
            continue
        queued.append((host, prev, runner, observe.cursors(store, host.id)))
    n = max(1, min(workers, MAX_WORKERS))
    with ThreadPoolExecutor(max_workers=n, thread_name_prefix="observe") as ex:
        futs: list[tuple[Host, HostObs | None, Future]] = [
            (h, p, ex.submit(_read, h, r, p, c, clock, timeout)) for h, p, r, c in queued
        ]
        for host, prev, fut in futs:  # host-id order; stored on this thread
            try:
                got = fut.result()
            except Exception as e:  # noqa: BLE001 - by type only, never the message
                got = _Read(0, pass_at, error=f"sample failed ({type(e).__name__})")
            done[host.id] = _store(store, host, prev, got)
    return [done[k] for k in sorted(done)]
