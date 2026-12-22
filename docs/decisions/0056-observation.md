<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0056 Observation

Status: accepted (op 2026-11-27) · Area: I. Onboarding

## Decision

Observation samples each host every 5 minutes without changing it and keeps hourly aggregates
only.

## Why

Deploy and reboot windows chosen by guess collide with real traffic. Watching a host's own load
shows when it is quiet, but only counts are needed: keeping log text, client addresses, user names
or commands would turn a timing aid into a store of private data (0044). So every sample is folded
into an hourly aggregate at once and the raw reads are dropped.

## Rules

1. **Who.** `observe sample` samples every host in the live config, approved or not.
   - A host that is paused (0033) or held (0026) is skipped with that reason.
   - A host's observation period starts at `observe start --host H [--hours N]` (N 1–720, default
     48), or else at its first sample, with 48 h. Learning continues after the period ends.
   - (amended 2026-12-01, op: `observe start` can also be run from the Observation page, the action `observe_start` of 0076 r4. A restart discards the current period, as on the CLI.)
2. **Slot.** Time is cut into 5-minute UTC slots. A host already sampled in the current slot is
   skipped ("already sampled in this slot"), so a duplicated timer never counts twice.
3. **Reads.** Fixed argv only:
   - `cat /proc/loadavg` (the first field) and `getconf _NPROCESSORS_ONLN`;
   - `ss -Htln` (the listening ports) and `ss -Htn state established`: counted per local port that
     is listening; the peer columns are dropped as each line is parsed;
     - (amended 2026-11-27 (plan 9 final review): an `ss -Htln` answer with no listening port
       fails the connections section ("ss listening: no listening ports") instead of folding
       zero connections; sshd alone listens, so an empty answer is a probe that saw nothing.)
   - `who`: the count of lines; the user names are dropped;
   - the access-log counter (rule 4);
   - `systemctl list-timers --all --no-legend` (the activated unit names), then
     `systemctl show -p Id,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic
     <unit>...` and `cat /proc/uptime`: the timer jobs that started since the previous sample, and
     their seconds;
     - (amended 2026-12-22: read as `env TZ=UTC0 LC_ALL=C systemctl show -p
       Id,ExecMainStartTimestamp,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic
       <unit>...` and `date +%s`, no longer `cat /proc/uptime`. In a container the uptime is the
       container's and the Monotonic stamps are the node's, so no job was counted. A job is
       placed by its wall-clock start against the host's own clock; its length is the difference
       of the two Monotonic stamps. A started job whose start cannot be read fails the section.)
   - `journalctl -q --no-pager -o short-unix --since=@<prev> --grep="session (opened|closed)"
     SYSLOG_IDENTIFIER=CRON`: cron job starts, and seconds paired by PID; everything after the PID
     is dropped.

   Nothing else is read. No log text, command line, user name, client address or URL is stored,
   logged or returned.
4. **Access logs.**
   - `sh -c <constant script> sh` reads the cursors on stdin as data, one line each:
     `<inode> <offset> <basename>`.
   - For each regular file (not a symlink) matching the two fixed globs, at most 64, it prints one
     line: `<inode> <size> <count> <basename>`. `<count>` is the newlines after the file's cursor
     offset, or `-` when there is no cursor.
   - An inode that changed, or a size below the offset, counts the whole new file (the file was
     rotated).
   - A basename that does not match `^[A-Za-z0-9._-]{1,128}$` is skipped.
5. **Gaps.** When a host's previous sample is more than 15 minutes old, the access-log counts and
   job starts of this sample are discarded and only the cursors are kept. Counts are never put
   into the wrong hour.
   - (amended 2026-11-28 (plan 10), r5: request counts are kept only when the previous sample is at
     most 7 min 30 s old (one slot plus half). Job starts and seconds keep the 15-minute gap. Was:
     "more than 15 minutes old … counts and job starts discarded".)
6. **Storage.**
   - Each sample folds into one `observe_hours` row per host and UTC hour:
     - `samples`;
     - `missing{section: n}`;
     - `load_per_core_sum` and `load_per_core_max`;
     - `conns{port: sum}` and `conns_sum`;
     - `sessions_sum` and `sessions_max`;
     - `requests{basename: n}` and `requests_total`;
     - `requests_samples` (how many samples had counts);
     - `job_starts` and `job_seconds`.
   - Rows older than 35 days are deleted at sample time.
   - `observe_hosts` keeps per host: `period_start`, `period_hours`, `last_slot`, `last_at`,
     `last_error`.
7. **Failures.**
   - A host that cannot be reached is did_not_run for that sample: nothing is folded, and
     `last_error` is set.
   - A failed section is counted in `missing` and the other sections still fold.
   - The first failure after a good sample, and the first good sample after a failure, each write
     one ledger row (`observe_failed` / `observe_recovered`). Ordinary samples write no ledger row.
     - (amended 2026-11-28 (plan 10), r7: an `observe_failed` / `observe_recovered` row is written
       in the same transaction as the host's state. The compare-and-set covers both the last good
       sample and the last attempt, so two overlapping passes never write the row twice or leave
       it unpaired.)
   - Exit codes: 0 when every host was sampled or skipped for a reason; 2 when any host was
     did_not_run.
8. **Load.** At most 8 hosts at once. Each remote call has a 20 s timeout.

## Tests

- A sentinel client IP, user name, URL and cron command in every fake output never appear in any
  stored row, ledger row or output.
- The same slot twice folds once.
- A 20-minute gap discards counts and keeps the cursors.
- A rotation counts the new file.
- An unreachable host is did_not_run and folds nothing.
