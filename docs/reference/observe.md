# Observe

Observation watches each host's own load and traffic, without changing it, so that deploy and
reboot windows can be chosen from real quiet hours (decision 0056). Only counts are kept,
folded into hourly aggregates at once: no log text, client address, user name, URL or command
is stored, logged or printed.

```sh
autohotfix observe sample --state S --config-dir C --keys-dir K --known-hosts F
autohotfix observe start  --state S --config-dir C --host h_1a2b3c4d --hours 48 --by alice
autohotfix observe status --state S --config-dir C [--host h_1a2b3c4d] [--json]
autohotfix observe propose --state S --config-dir C [--host h_1a2b3c4d]
```

`start` and `propose` can also be run from the board's Observation page: see
[Starting and proposing from the board](#starting-and-proposing-from-the-board).

- **`sample`** reads every host in the live config once, approved or not: load per core,
  established connections per listening port, logged-in sessions, new access-log lines (the
  files `/var/log/apache2/*access*.log` and `/var/log/nginx/*access*.log`), and timer and cron
  job starts. At most 8 hosts at once; every remote call has a 20 s timeout. `--key F` works
  in place of `--keys-dir`. It prints one line per host:
  - `sampled` (with `missing: …` naming any section that could not be read; the rest folds);
  - `skipped` for a paused or held host, or one already sampled in this 5-minute slot;
  - `did_not_run` for a host that cannot be reached: nothing is folded, and the first such
    failure after a good sample writes an `observe_failed` ledger row (the first good sample
    after it writes `observe_recovered`).

  It exits 0 when every host was sampled or skipped, and 2 when any host did not run. The
  first sample of a host, or one more than 15 minutes after the previous, counts no requests
  or job starts (there is no interval to count over); neither does the first good read after
  an access-log read failed. Two overlapping runs never count a host twice: the later one
  skips it ("another pass recorded this host"). Hourly rows older than 35 days are deleted.
- **`start`** begins a host's observation period now, for `--hours` (1–720, default 48). A
  host never started gets a 48 h period from its first sample. Sampling goes on after the
  period ends.
- **`status`** shows per host the period start and end, samples got and expected (the
  5-minute slots elapsed in the period so far), coverage %, the last sample, the last error,
  `complete: yes|no` (the period has ended) and the last refused window proposal.
- **`propose`** turns a finished period into a window proposal per host (decision 0057), for a
  person to approve like any config proposal. The host's hourly rows since the period start go
  into 24 hour-of-day buckets by local time (the host's `windows.tz`); a bucket with under 12
  samples, no good sample of a section or no counted request is never trusted, and a refusal names
  each such bucket with its reason (`04 no good conns sample`). Each covered bucket is scored 0-5
  (requests, established
  connections, load per core, sessions and job seconds, each against the busiest bucket). The
  quietest block of 5 consecutive covered buckets (wrapping midnight; ties go to the earliest
  start) gives the deploy window, its middle 4 hours with a 30-minute margin each end, and the
  quietest of its buckets 1-3 gives a 90-minute reboot window inside it. Refused, with the
  reason printed and shown by `status`: the period has not ended, the host was never observed,
  or no block of 5 covered buckets exists. A value equal to the config is not proposed (and
  supersedes an open `observe` proposal); the proposal records the config version it was made
  against, and `proposals approve` refuses it (exit 5) once the config has moved on: run
  `propose` again. One line per host; exit 0 when every host was proposed or equal, 2 otherwise.

**Lab coverage.** `tests/lab/test_observe_lab.py` (opt-in, on a real LXC container after
`init`, `discover`, a password import, `inventory` and approving its proposals) takes three
`sample` passes over real ssh with an injected clock 5 minutes apart: every section folds with
nothing missing, no stored observe row or ledger payload holds the host's address, hostname or
a user name, and sampling leaves the access logs' sizes and mtimes as they were. Request
counting is exercised on a real host only when it runs nginx or Apache; the lab container runs
neither, so there it is reported as skipped and the requests section must be an honest zero
(unit tests cover the counting).

The appliance image runs `sample` every 5 minutes by itself; the console's `Jobs:` line shows the last result. On a machine you set up yourself, run it every 5 minutes from cron:

```cron
*/5 * * * * autohotfix observe sample --state S --config-dir C --keys-dir K --known-hosts F
```

## Host status and workers

Besides the observation reads above, every `sample` also reads each host's resources and its
systemd services and timers, for the board's Hosts and Workers pages (decision 0079; see
[Hosts and Workers](board.md#hosts-and-workers)).

- **One more connection per host.** It runs in the same 5-minute sample, after the other reads,
  as a single `sh -c` of a constant script with no argument; no config value is ever put in it.
  It has its own 20 s timeout and its own result (ok, or why not). A failed host-status read
  never changes the observation result, and a failed observation still stores a good host-status
  read. The read can take up to 20 s per host; hosts are read in parallel (at most 8 at once), so
  this is not added up over the pass.
- **Only reads, no sudo.** The script uses `cat`, `head` and `grep` on `/proc/stat`,
  `/proc/meminfo`, `/proc/loadavg` and `/proc/uptime`; `uname -r`; `getconf _NPROCESSORS_ONLN`;
  `systemd-detect-virt`; `systemctl list-units`, `systemctl list-timers` and `systemctl show`
  (only the properties `Id`, `ActiveState`, `SubState`, `Result`, `NRestarts`, `MemoryCurrent`,
  `ActiveEnterTimestampMonotonic`, `UnitFileState`, `TriggeredBy`, `Unit`, `LastTriggerUSec` and
  `NextElapseUSecRealtime`, for at most 400 units, timers and their services first);
  `test -e /run/reboot-required`; and the `ID` and `VERSION_ID` lines of `/etc/os-release`, read
  with `grep` (the file is never sourced, so nothing in it runs). It writes nothing on the host.
  On a host without systemd the unit sections come back empty: the host's stored units are then
  left as they were (the unit list is unknown, not empty), and a host that never had any shows
  "No workers stored." on its host page.
- **Privacy.** No log text, command line, user name, client address or URL is stored. A template
  instance name is cut when each line is read: `vpn@wg0.service` becomes `vpn@….service` before
  anything is kept, logged or shown. What is kept per host is its latest resources, kernel,
  distribution, kind, reboot flag and result, its latest unit rows (each with its last restart
  counter, used only to compute the increase between samples), and a 24 h record of those
  increases.
- **When it is recorded.** For each host that is read in a pass. A host that is paused, held, has
  no key or cannot be reached is recorded as not sampled with that reason (`paused`, `held`,
  `no key`, `unreachable`, or the error class). A host skipped because it was already sampled in
  the slot, or by another pass, is not rewritten. A host whose last record is older than 15
  minutes shows as `stale` on the board.

## Starting and proposing from the board

The Observation page runs `observe start` and `observe propose` (decision 0076). They are
ordinary board actions: present whenever a config version exists, with no extra `board serve`
flag, and each needs who and why.

- **Start observing.** Each host has a form with an hours box (1 to 720, default 48). Only a
  whole number is accepted: `48.0`, ` 48`, `1e2`, `0` or `721` is a bad request (HTTP 400 naming
  `hours`), and a host not in the config is one naming `host`. For a host already being observed
  the form is titled "restart observation (the current period is discarded)": as with the CLI,
  a restart begins a new period now. The message is `observation of <host> started for <h> h`.
- **Propose windows.** A host whose period has ended has a "Propose windows" button; it runs
  `observe propose --host` for that host. "Propose for all finished" at the top runs it for every
  host whose period has ended, in config order, and never for an unfinished one; with none
  finished it says "no finished observation period" and writes nothing. The message has one part
  per host: `propose: <host> proposed (#<id>)`, `propose: <host> equal` or
  `propose: <host> refused: <why>`. Approve a proposal on the Proposals page.
- **Rows.** The CLI's own rows (`observe_started`, the proposal) are written as by the CLI, then
  one `board_observe_start` or `board_observe_propose` row with `by`, `reason` and
  `"via": "board"`.

`sample` stays a timer or cron job; the board does not take samples.
