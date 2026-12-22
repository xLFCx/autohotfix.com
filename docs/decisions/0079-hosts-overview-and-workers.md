<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0079 Hosts overview and workers page

Status: accepted (op 2026-12-05) · Area: G. Alerts and visibility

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
     read in a subshell (amended 2026-12-05, final branch review: read with `grep` for those two
     lines and never sourced, so nothing in the file runs). All are read-only. No sudo. Nothing
     on the host is written or started.
   - `systemctl list-units` lists every loaded service and timer. `systemctl show` then reads only
     these properties: `Id`, `ActiveState`, `SubState`, `Result`, `NRestarts`, `MemoryCurrent`,
     `ActiveEnterTimestampMonotonic`, `UnitFileState`, `TriggeredBy`, `Unit` (a timer's activated
     service), `LastTriggerUSec`, `NextElapseUSecRealtime`. (amended 2026-12-22:
     `ActiveEnterTimestamp`, no longer the Monotonic one, which in a container counts from the
     node's boot; "since" is the sample's time minus it.)
   - The `show` batch is capped at 400 units. Timers and the services they activate are taken
     first, then the other services. When the cap truncates the list, the host's sample records
     "units: truncated" and the host page says so; units beyond the cap are not judged and not
     shown.
   - The output is one text with a fixed set of sections, each always printed (empty when its
     command is missing, as in a container without systemd). A section that is empty or cannot be
     parsed is "unknown", never a crash and never a guessed value.
   - This read and the observation reads of 0056 fail independently: a failed one never fails the
     other.
2. **Privacy.** 0056 r3 stands and is extended.
   - No log text, command line, user name, client address, URL or template-instance name is
     stored, logged or rendered.
   - A template instance is cut while each line is parsed, before anything else sees it:
     `vpn@wg0.service` becomes `vpn@….service`, and `bar@alice@example.com.service` becomes
     `bar@….service` (the cut is at the first `@`).
   - Instances of one template collapse into one tile and one row, "×N", which takes the worst
     state among them (the order of r4). (amended 2026-12-05, final branch review: "×N" is shown
     only when N > 1.) The host page gives `systemctl list-units 'vpn@*'` (the
     template's name) as the command to read them on the host.
   - Every unit name is escaped like any other value (0068 r7).
3. **What counts as a worker.**
   - Services whose ActiveState is `active`, `activating`, `reloading` or `failed`; services that
     are enabled, inactive and have an empty `TriggeredBy` (idle, r4); and all timers.
   - An enabled, inactive service whose `TriggeredBy` is set (by a timer, socket or path) is NOT a
     worker: the unit that triggers it is. It is still read, so a timer can be judged by it (r4).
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
     `success`. The service is looked up in the same `systemctl show` output (it need not be a
     stored worker); when it is not there, the timer's own Result is used;
   - **warning**: 3 or more restarts in 24 h, or `activating`/`reloading` in 3 or more consecutive
     samples (the counter of r5), or a timer overdue: both its last and next trigger are known,
     interval = next − last, and now > next + interval; (amended 2026-12-05, final branch
     review: "now" is the time of the host's sample, not the page's clock, and next must be later
     than last; the detail line says "next run overdue" only then, and "next due" when the page's
     clock is past next but the sample was not overdue);
   - **idle**: UnitFileState `enabled`, ActiveState `inactive`, not failed, `TriggeredBy` empty;
   - **ok**: otherwise.
   - Restarts are counted from the change of `NRestarts` between samples. A drop (the counter was
     reset) counts 0, never a negative number; a unit that disappears and comes back starts fresh.
   - **Not sampled** is its own outcome, with its reason: never sampled (no snapshot);
     `stale (last sample <age> ago)` (a snapshot older than 15 minutes); paused (0033); held
     (0026); unreachable; or `sample failed: <why>`. Its workers and its row are not sampled,
     never ok, and are counted separately.
   - One severity order is used everywhere (banner colour, the worst state of "×N", sorting):
     failed, then not sampled, then warning, then idle, then ok.
5. **Storage.**
   - The state DB keeps the latest snapshot per host (resources, kernel, distro, kind, reboot flag,
     "units: truncated", collected-at, ok or its why) and the latest row per host and unit. A unit
     absent from a sample is deleted.
   - Per host and unit, a counter of consecutive samples in `activating` or `reloading`; any other
     state resets it to 0.
   - A 24 h ring of restart increments per host and unit (the per-sample increase of `NRestarts`,
     never the raw counter); entries older than 24 h are deleted at sample time.
   - CPU % is the busy share of the `/proc/stat` delta against the host's previous sample
     (busy = total − idle − iowait). The first sample has none and shows `–`, never 0 %. A missing
     or zero `MemTotal` shows `–`.
6. **The Hosts overview.** (amends 0068 r3) One row per host in the config, with:
   - a status dot; the host id; the kind (VM, LXC or host, from `systemd-detect-virt`);
   - the newest run's row counts per status in these columns: `apply_now`, `needs_you`,
     `needs_human`, `major`, `refused`, `watch`, `reboot_work`, `did_not_run`, `other` (every
     other row status) and `total` (all rows). Each status counts in exactly one column;
   - load/cores; a CPU bar; a RAM bar; uptime; kernel and distro;
   - badges: approved or watch; `paused until <time>` and `held` while a pause or hold is on;
     reboot needed (from the sample); stale-library services (from the newest run's stale rows).
   - Bars are amber at 80 % or more and red at 95 % or more.
   - What 0068 r3 showed and this row does not, the deploy and reboot windows (with their time
     zone) and the did_not_run whys, moves to the host page `/hosts/<id>`.
   - The dot is decided in this order; the first match wins, and its text gives the reason
     (including a pause or hold):
     1. red if any newest-run row is `needs_human`, `did_not_run`, `kill_switch` or `breaker`;
     2. grey if the host is not sampled (worker states are then ignored);
     3. red if any worker is failed;
     4. amber if any worker is warning, any row is `needs_you`, `major` or `refused`, or a reboot
        is required;
     5. green otherwise.
   - (amended 2026-12-06, 0081 r3: a `held_upstream` column, headed "Held upstream", counts those
     rows before `other`; step 4 is also amber when a `held_upstream` row of the host carries a
     known vulnerability (`vulns` or `unfixed` not empty: a fix held back by a package hold or a
     pin counts too). A plain upstream pin does not change the dot.)
7. **The Workers page.** `/workers`, in the navigation between Hosts and Observation.
   - A banner "N ok, N warning, N failed, N idle, N not sampled", coloured by the worst state (the
     order of r4), with the newest collected-at time.
   - A GET form. `?q=` matches the host id OR the unit name, case-insensitive, as a substring; a
     host-id match shows all that host's units. `?problems=1` keeps only failed, warning and not
     sampled. The two combine with AND.
   - One collapsible group per host, open when it holds a problem, with the System group of r3
     inside it. Tiles are sorted by the order of r4, worst first.
   - One tile per worker (templates collapsed, r2): name, state, one detail line, and the restarts
     in 24 h when more than 0.
   - Each tile links to the host page's Workers table, which lists the same units and shows the
     exact command to read a unit's logs on the host: `journalctl -u <unit>` (`journalctl -u
     shop.service`). The board never reads or shows the log itself.
8. **Read-only.**
   - Nothing on these pages is an action; no POST, no button that changes a host or the state.
   - No host address appears on any page (0068 r7): hosts are shown by id. Access to the pages is
     that of every board page (0067).
   - The board's Content-Security-Policy is unchanged: no inline style and no script.

## Tests

- r1: a fake runner for `web-01` sees exactly one `sh -c` call with the constant script, no
  argument after `sh`, a 20 s timeout, and no config value in the script string.
- r1: with 450 units, the timers and their services are in the `show` batch, the host records
  "units: truncated" and its page says so.
- r1: an empty units section (no systemd) and an unparsable memory section are shown as unknown;
  nothing raises.
- r2: `vpn@192.0.2.7.service` and `vpn@wg0.service` on `web-01` are stored and shown as one
  `vpn@….service ×2`; the sentinel instance names appear in no stored row, log line or page.
- r2: a unit named `<script>x</script>.service` and `bar@alice@example.com.service` are never
  stored or rendered verbatim: the first is escaped, the second is `bar@….service`.
- r3: `shop.service` (active) and `report.timer` are workers; `cron.service` is in "System (1)",
  which is closed while it is ok and open when it fails.
- r3: `report.service`, enabled and inactive with `TriggeredBy=report.timer`, is not a worker;
  `shop-idle.service`, enabled and inactive with no `TriggeredBy`, is idle.
- r4: a failed `report.timer` on `db-01` is failed; 2 restarts are ok and 3 are warning; a timer
  exactly one interval late is ok and one just over is warning; an `NRestarts` drop counts 0.
- r4: `activating` in 2 consecutive samples is ok and in 3 is warning; a sample in `active` in
  between resets the count.
- r4: a failed unit with 3 restarts is failed, not warning; an enabled, inactive unit with 3
  restarts is warning, not idle.
- r4: `app-01` with no snapshot is "never sampled"; with a 16-minute-old one "stale"; with
  `ok=0, why=unreachable` "unreachable"; paused and held hosts give those reasons; none is ok.
- r5: a unit missing from the next sample is deleted; the first sample's CPU is `–`; a ring entry
  older than 24 h is gone after the next sample; `MemTotal` 0 or missing shows `–`.
- r6: every row status of the engine counts in exactly one column and `total` is the sum; a bar at
  79.9 % is plain, 80 % amber, 95 % red; each dot step is reached by its own case, and a
  not-sampled host with a failed stored worker is grey; the badges show approved or watch,
  `paused until`, `held`, reboot needed and stale-library services.
- r7: `/workers?q=shop` shows only `web-01` and `shop.service`; `?q=WEB-01` shows all of `web-01`;
  `?q=shop&problems=1` shows nothing while `shop.service` is ok; the banner counts `app-01` as not
  sampled; the host page shows `journalctl -u shop.service`.
- r8: `192.0.2.10`, the address of `web-01`, appears in no page; the pages have no form that
  POSTs and no inline style or script; the CSP header is unchanged.
