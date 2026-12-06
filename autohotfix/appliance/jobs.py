# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The cron job wrapper: `autohotfix appliance job sample|notify|run` (decision 0078 r8).

Before the first config import every job would exit 2 ("no config version exists"); the wrapper
reports `waiting` instead (exit 0, silent) so cron mails nothing. A missing config dir is NOT
waiting: it is a broken image, reported did_not_run (exit 2). `run` holds the engine flock.

After `notify`, its status also carries `cut_off` (launch review B3): the ids of the imported
hosts whose key line allows only an address this machine no longer has (`importer.access`), or
null when that cannot be told. This job runs as the board user, which may read the state DB;
the root console never opens it and reads only this field, through `rootio` (decision 0078 r7
as amended 2026-12-05).

Each job also writes `log/<job>.log` and, while its command runs, `running-<job>.json` (pid and
start); `run` passes `--progress` so the engine names its host and lane (decision 0081 r1,
`joblog`). All of it is in the board's STATUS_DIR, written as the board user.
"""

from __future__ import annotations

import fcntl
import json
import os
import sys
import time
from contextlib import suppress
from pathlib import Path

from autohotfix._time import utc_now_iso
from autohotfix.appliance import datadisk, joblog
from autohotfix.config.write import config_dir_versions, load_live
from autohotfix.importer import access
from autohotfix.state.readonly import open_read_only

JOBS = ("sample", "notify", "run")


def argv(job: str, L) -> list[str]:
    """The exact command line for `job`, from layout `L`."""
    s, c = str(L.STATE), str(L.CONFIG)
    if job == "sample":
        return ["autohotfix", "observe", "sample", "--state", s, "--config-dir", c,
                "--keys-dir", str(L.KEYS), "--known-hosts", str(L.KNOWN_HOSTS)]  # fmt: skip
    if job == "notify":
        return ["autohotfix", "notify", "send", "--config-dir", c, "--state", s,
                "--secrets-dir", str(L.SECRETS)]  # fmt: skip
    if job == "run":
        return ["autohotfix", "run", "--config-dir", c, "--state", s, "--keys-dir", str(L.KEYS),
                "--known-hosts", str(L.KNOWN_HOSTS), "--secrets-dir", str(L.SECRETS),
                "--progress", str(L.RUN_PROGRESS)]  # fmt: skip
    raise ValueError(f"unknown job {job!r}")


def write_status(L, name: str, doc: dict) -> None:
    """Atomic (temp + rename), mode 0640, in STATUS_DIR."""
    d = Path(L.STATUS_DIR)
    d.mkdir(parents=True, exist_ok=True)
    final = d / name
    tmp = d / f".{name}.tmp{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(doc, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o640)
        os.replace(tmp, final)
    except BaseException:
        with suppress(OSError):
            tmp.unlink()
        raise


def _flock(path: Path, timeout_s: float):
    """An open fd holding LOCK_EX on `path`, or None when still busy after `timeout_s`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o640)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                return None
            time.sleep(0.05)


def cut_off(L, lr) -> list[str] | None:
    """The imported hosts cut off by an address change, in config order; None: cannot tell."""
    try:
        _, cfg = load_live(L.CONFIG)
        store = open_read_only(L.STATE)
        try:
            rows = access.recorded(store)
            if not any(h.id in rows for h in cfg.hosts):
                return []
            return [m.host for m in access.mismatched(cfg, store, access.own_addresses(lr))]
        finally:
            store.close()
    except Exception:  # noqa: BLE001 - null: the console says it cannot tell
        return None


def _log(L, job: str, started: str, rc: int, outcome: str, out: bytes, err: bytes,
         reason: str | None = None) -> str | None:  # fmt: skip
    path = Path(L.JOB_LOG_DIR) / f"{job}.log"
    return joblog.append(path, job, started, utc_now_iso(), rc, outcome, out, err, reason=reason)


def run_summary(stdout: bytes) -> str:
    """`run`'s one log line instead of its stdout JSON (task 6 review ruling 1): `summary
    outcome=<o> rows=<n> <status>=<count> ...` (statuses sorted), or `summary unreadable: <type>`."""
    try:
        doc = json.loads(stdout)
        rows = doc["rows"]
        counts: dict[str, int] = {}
        for r in rows:
            st = r["status"]
            if not isinstance(st, str):
                raise TypeError("status")
            counts[st] = counts.get(st, 0) + 1
        tally = "".join(f" {k}={v}" for k, v in sorted(counts.items()))
        return f"summary outcome={doc['outcome']} rows={len(rows)}{tally}"
    except Exception as e:  # noqa: BLE001 - the log says it could not read it
        return f"summary unreadable: {type(e).__name__}"


def _unmark(L, job: str) -> None:
    for p in (Path(L.STATUS_DIR) / f"running-{job}.json",
              *([Path(L.RUN_PROGRESS)] if job == "run" else [])):  # fmt: skip
        try:
            joblog.clear_running(p)
        except OSError as e:
            sys.stderr.write(f"autohotfix: {job}: {p.name} not removed: {type(e).__name__}\n")


def main(job: str, L, lr, lock_timeout_s: float = 600.0) -> int:
    """One job: its status file, its log lines and, while the command runs, its running marker
    (decision 0081 r1). Nothing ran (no data disk, waiting): no marker, no log line. A log that
    cannot be written never changes the rc: the status says `log: not written: <type>`."""
    name = f"job-{job}.json"
    if not datadisk.marker_ok(Path(L.MARKER)):
        return 0  # the data disk is not mounted and set up (or is 0.1.0's): nothing to write into
    started = utc_now_iso()
    try:
        versions = config_dir_versions(L.CONFIG)
    except OSError as e:
        doc = {"outcome": "did_not_run", "reason": f"config dir: {e}", "at": utc_now_iso()}
        if note := _log(L, job, started, 2, "did_not_run", b"", b"", doc["reason"]):
            doc["log"] = note
        write_status(L, name, doc)
        return 2
    if not versions:
        write_status(L, name, {"outcome": "waiting", "reason": "not set up yet"})
        return 0
    fd = None
    if job == "run":
        fd = _flock(Path(L.ENGINE_LOCK), lock_timeout_s)
        if fd is None:
            doc = {"outcome": "did_not_run", "reason": "engine lock busy", "rc": 2,
                   "at": utc_now_iso()}  # fmt: skip
            if note := _log(L, job, started, 2, "did_not_run", b"", b"", "engine lock busy"):
                doc["log"] = note
            write_status(L, name, doc)
            return 2
        started = utc_now_iso()  # ruling 5: "running since" is when the lock was taken
    try:
        try:
            joblog.mark_running(Path(L.STATUS_DIR) / f"running-{job}.json", job, os.getpid(),
                                started)  # fmt: skip
        except OSError as e:  # the job still runs; Activity then shows it idle
            sys.stderr.write(f"autohotfix: {job}: running marker not written: "
                             f"{type(e).__name__}\n")  # fmt: skip
        try:
            res = lr.run(argv(job, L), timeout=3600.0)
        finally:
            _unmark(L, job)
    finally:
        if fd is not None:
            os.close(fd)
    if res.rc != 0 and res.stderr:
        sys.stderr.write(res.stderr.decode(errors="replace"))  # cron mails a failure
    outcome = {0: "passed", 1: "failed"}.get(res.rc, "did_not_run")
    doc = {"outcome": outcome, "rc": res.rc, "at": utc_now_iso()}
    out, err = res.stdout or b"", res.stderr or b""
    if job == "run":  # stderr lines, then one summary line, never the raw JSON (ruling 1)
        out, err = err, run_summary(out).encode()
    if note := _log(L, job, started, res.rc, outcome, out, err):
        doc["log"] = note
    if job == "notify":
        doc["cut_off"] = cut_off(L, lr)
    write_status(L, name, doc)
    return res.rc
