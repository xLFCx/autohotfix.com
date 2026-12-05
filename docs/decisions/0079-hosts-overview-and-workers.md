<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0079 Hosts overview and workers page

Status: proposed · Area: G. Alerts and visibility

## Decision

The sample job of 0056 also reads each host's resources and its systemd services and timers, with
one constant read-only script. The board's Hosts page becomes an overview (update counts per
status, load, CPU, RAM, uptime, kernel, badges), and a new Workers page judges every service and
timer as ok, warning, failed, idle or not sampled. Nothing on either page is an action.

## Why

The board says what the engine will install, but not whether the hosts it installs on are well: a
failed service, a timer that stopped firing or a host near its memory limit stays invisible until
something breaks. The sample job already connects to every host every 5 minutes, so one more read
costs little. It stays a reading aid, not a store of private data (0044, 0056 r3): unit names are
kept, never their logs, command lines or instance names, and a host that was not sampled says so
instead of looking healthy (0039).

## Rules

1. **What the sample reads.**
   - Each sample makes ONE extra connection per host: `sh -c <script> sh` with the script a
     constant in the code, through the same guard as the other reads (0056 r8), timeout 20 s. The
     script takes no arguments; no config value ever enters the script string.
   - The script only reads, and uses exactly these: `cat`, `head` and `grep` on `/proc` files
     (`/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `/proc/uptime`); `uname -r`;
     `getconf _NPROCESSORS_ONLN`; `systemd-detect-virt`; `systemctl list-units`, `list-timers`
     and `show`; `test -e /run/reboot-required`; and `ID` and `VERSION_ID` of `/etc/os-release`,
     read in a subshell. All are read-only. No sudo. Nothing on the host is written or started.
   - `systemctl show` reads only these properties: `Id`, `ActiveState`, `SubState`, `Result`,
     `NRestarts`, `MemoryCurrent`, `ActiveEnterTimestampMonotonic`, `UnitFileState`, `TriggeredBy`,
     `Unit` (a timer's activated service), `LastTriggerUSec`, `NextElapseUSecRealtime`, for at most
     400 units.
   - The output is one text with a fixed set of sections, each always printed (empty when its
     command is missing, as in a container without systemd). A section that cannot be parsed is
     "unknown", never a crash and never a guessed value.
   - This read and the observation reads of 0056 fail independently: a failed one never fails the
     other.
2. **Privacy.** 0056 r3 stands and is extended.
   - No log text, command line, user name, client address, URL or template-instance name is
     stored, logged or rendered.
   - A template instance is cut while each line is parsed, before anything else sees it:
     `vpn@wg0.service` becomes `vpn@….service`.
   - Instances of one template collapse into one tile and one row, "×N", which takes the worst
     state among them. The host page gives `systemctl list-units 'vpn@*'` (the template's name) as
     the command to read them on the host.
   - Every unit name is escaped like any other value (0068 r7).
3. **What counts as a worker.**
   - Services whose ActiveState is `active`, `activating`, `reloading` or `failed`; services that
     are enabled but inactive (idle, r4); and all timers.
   - Distro plumbing is collected and judged like any unit but shown in a per-host group
     "System (N)", which starts closed unless it holds a failed or warning unit. A unit is plumbing
     when its name, without the `.service` or `.timer` suffix, matches one of: `systemd-*`,
     `dbus*`, `getty@*`, `serial-getty@*`, `user@*`, `user-runtime-dir@*`, `modprobe@*`, `ssh`,
     `sshd`, `cron`, `rsyslog`, `polkit`, `udisks2`, `unattended-upgrades`, `apt-daily*`,
     `apt-daily-upgrade*`, `e2scrub*`, `fstrim`, `logrotate`, `man-db`, `dpkg-db-backup`,
     `getty-static`, `networking`, `ifupdown*`, `chrony*`, `qemu-guest-agent`, `console-setup`,
     `keyboard-setup`, `kmod*`, `plymouth*`, `blk-availability`, `lvm2-*`.
4. **Judgement.** Each worker gets exactly one state. The order is: failed, then warning, then
   idle, then ok; the first that matches wins. Not sampled (below) overrides all of them.
   - **failed**: ActiveState `failed`, or a timer whose activated service's last Result is not
     `success` (the timer's own Result when that service is not in the snapshot);
   - **warning**: 3 or more restarts in 24 h, or `activating`/`reloading` in 3 or more consecutive
     samples, or a timer overdue: both its last and next trigger are known, interval = next − last,
     and now > next + interval;
   - **idle**: UnitFileState `enabled`, ActiveState `inactive`, not failed, `TriggeredBy` empty;
   - **ok**: otherwise.
   - Restarts are counted from the change of `NRestarts` between samples. A drop (the counter was
     reset) counts 0, never a negative number; a unit that disappears and comes back starts fresh.
   - **Not sampled** is its own outcome. A host whose snapshot is missing or older than 15 minutes
     is not sampled, with its reason: paused (0033), held (0026), unreachable, or
     `sample failed: <why>`. Its workers and its row are not sampled, never ok, and are counted
     separately.
5. **Storage.**
   - The state DB keeps the latest snapshot per host (resources, kernel, distro, kind, reboot flag,
     collected-at, ok or its why) and the latest row per host and unit. A unit absent from a sample
     is deleted.
   - A 24 h ring of restart counts per host and unit; older entries are deleted at sample time.
   - CPU % is the busy share of the `/proc/stat` delta against the host's previous sample
     (busy = total − idle − iowait). The first sample has none and shows `–`, never 0 %. A missing
     or zero `MemTotal` shows `–`.
6. **The Hosts overview.** One row per host in the config, with:
   - a status dot; the host id; the kind (VM, LXC or host, from `systemd-detect-virt`);
   - the newest run's row counts per status in these columns: `apply_now`, `needs_you`,
     `needs_human`, `major`, `refused`, `watch`, `reboot_work`, `did_not_run`, `other` (every
     other row status) and `total` (all rows). Each status counts in exactly one column;
   - load/cores; a CPU bar; a RAM bar; uptime; kernel and distro;
   - badges: reboot needed (from the sample) and stale-library services (from the newest run's
     stale rows).
   - Bars are amber at 80 % or more and red at 95 % or more.
   - The dot is red when any worker is failed, or any newest-run row is `needs_human`,
     `did_not_run`, `kill_switch` or `breaker`; amber when any worker is warning, or any row is
     `needs_you`, `major` or `refused`, or a reboot is required; grey when the host is not
     sampled; green otherwise.
7. **The Workers page.** `/workers`, in the navigation between Hosts and Observation.
   - A banner "N ok, N warning, N failed, N idle, N not sampled", coloured by the worst state, with
     the newest collected-at time.
   - A GET form: `?q=` keeps the hosts and units whose name contains the text; `?problems=1` keeps
     only failed, warning and not sampled.
   - One collapsible group per host, open when it holds a problem, with the System group of r3
     inside it.
   - One tile per worker (templates collapsed, r2): name, state, one detail line, and the restarts
     in 24 h when more than 0.
   - Each tile links to the host page's Workers table, which lists the same units and shows the
     exact command to read a unit's logs on the host: `journalctl -u <unit>` (`journalctl -u
     shop.service`). The board never reads or shows the log itself.
8. **Read-only.**
   - Nothing on these pages is an action; no POST, no button that changes a host or the state.
   - No host address appears on any page (0067, 0068 r7): hosts are shown by id.
   - The board's Content-Security-Policy is unchanged: no inline style and no script.

## Tests

- r1: a fake runner for `web-01` sees exactly one `sh -c` call with the constant script, no
  argument after `sh`, a 20 s timeout, and no config value in the script string.
- r2: `vpn@192.0.2.7.service` and `vpn@wg0.service` on `web-01` are stored and shown as one
  `vpn@….service ×2`; the sentinel instance names appear in no stored row, log line or page.
- r3: `shop.service` (active) and `report.timer` are workers; `cron.service` is in "System (1)",
  which is closed while it is ok and open when it fails.
- r4: a failed `report.timer` on `db-01` is failed; 2 restarts are ok and 3 are warning; a timer
  exactly one interval late is ok and one just over is warning; an `NRestarts` drop counts 0;
  `app-01` with a 16-minute-old snapshot is not sampled, never ok.
- r5: a unit missing from the next sample is deleted; the first sample's CPU is `–`.
- r6: every row status of the engine counts in exactly one column; a bar at 79.9 % is plain, 80 %
  amber, 95 % red; each dot colour is reached by its own case.
- r7: `/workers?q=shop` shows only `web-01` and `shop.service`; `?problems=1` hides ok and idle;
  the banner counts `app-01` as not sampled; the host page shows `journalctl -u shop.service`.
- r8: `192.0.2.10`, the address of `web-01`, appears in no page; the pages have no form that
  POSTs and no inline style or script; the CSP header is unchanged.
