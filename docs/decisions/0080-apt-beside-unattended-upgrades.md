<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0080 apt updates beside unattended-upgrades

Status: accepted (op 2026-12-05) · Area: F. OS packages

## Decision

autohotfix does not replace `unattended-upgrades`. On a host where it is on, autohotfix only
watches the pending apt updates, labels them security or regular, and alerts the person; it never
installs, removes or holds an apt package there. On a host where it is not on, autohotfix installs
apt updates itself, exactly as before. Which of the two applies is decided again at every apt plan.
apt packages are also checked against the vulnerability database (0064).

## Why

A host that already runs `unattended-upgrades` has a working installer for security updates. A
second writer on the same package system races it for the dpkg lock and can break a half-finished
run. But a person still needs to know what is pending, what has been waiting too long, and what
the host's sources will never offer. Where nothing installs apt updates, autohotfix keeps that job.

## Rules

1. **Who installs: the mode check.** Before each apt plan, autohotfix reads three facts on the host
   with fixed, read-only commands run as the SSH user (no new privilege, 0021):
   - `dpkg-query -W -f '${db:Status-Abbrev}' unattended-upgrades` says `ii` (installed);
   - `apt-config dump APT::Periodic::Unattended-Upgrade APT::Periodic::Enable` says it is on:
     `Unattended-Upgrade` is neither `0` nor absent, and `Enable` is not `0`;
   - `systemctl show apt-daily-upgrade.timer -p UnitFileState -p ActiveState -p NextElapseUSecRealtime -p LastTriggerUSec`
     says the timer is enabled (`enabled`, `static`, `enabled-runtime` or `alias`) and active.
   - **Watch mode** is all three. Anything else, including an installed but switched-off updater
     or a disabled or masked timer, is **install mode**: an updater that is off protects nothing.
   - `apt.enabled: false` in a host's config forces watch mode, whatever `unattended-upgrades`
     says: autohotfix never installs apt packages there, but still plans, labels, alerts and runs
     the vulnerability check, all read-only. The board gives the reason `apt installs off in config`.
   - A probe that cannot run, or answers in an unexpected shape, makes the host's apt `did_not_run`
     with the why `could not tell whether unattended-upgrades is on` (0021). It never falls back to
     install mode on an unknown answer, because that could make two writers.
   - A change of mode since the last plan writes a ledger row and sends one notice, titled
     `apt mode <host>: unattended-upgrades is now on|off`, priority default. A notice is a one-shot
     event: sent once per ledger row, recorded so a later pass never resends it, with no RECOVERED.
   - The host page shows the mode and the timer's last and next run.
2. **Security or regular.** The plan reads the archive (`a=`) and codename (`n=`) of each package
   file beside the origin and label it already reads.
   - An upgrade is **security** when any file that offers the candidate version has an archive or
     codename ending in `-security` (`trixie-security`, `noble-security`). Ubuntu also publishes
     the same version to `-updates`, so any one file is enough. Otherwise it is **regular**.
   - A field that cannot be read keeps today's rule: the row is `origin_unknown`, never
     automatic, labelled `security: unknown`, and counted as security for alerting (fail toward telling).
   - **Priority packages** are built in and not configurable: `openssl`, `libssl*`, `linux-image-*`,
     `linux-signed-*`, `grub*`, `shim*`, `nginx*`, `postgresql*`, `docker*`, `containerd*`,
     `openvpn*`, `openssh-server`, `sudo`, `libc6`.
   - The row's why carries the label: `security update` or `regular update`.
3. **Watch-mode rows.** In watch mode the plan runs as before (index refresh, simulation,
   classification), then no row is admissible: nothing reaches `place()`, `apply_apt` or
   `rollback_apt`. The only write on the target is the existing index refresh.

   | update | status | why |
   |---|---|---|
   | security, not reboot work | `apt_watch` (automatic list) | `unattended-upgrades will install this` |
   | security, pending past the next run (below) | `needs_you` | `unattended-upgrades has not installed this (held back, filtered by its origins, or failing); see its log` |
   | regular | `apt_watch` | `regular update; unattended-upgrades on this host is not set to install it` |
   | reboot work (0035) | `apt_watch`, as the rows above (security or regular) | watched too: the reboot plan is handed no packages, since it would install them |

   - `apt_watch` is a new status: automatic, never admissible, never `did_not_run`. It is not
     `watch`, which already means a host under watch (0058).
   - **Past the next run:** a security row first seen at T becomes `needs_you` once the timer's
     last trigger is later than T + 1 h (the run after it appeared has happened, plus slack for
     its random delay), or when T is more than 48 h old and the timer's value cannot be read.
   - First-seen times are kept in their own store keyed by host, package and candidate version.
     The fair-queue clock of 0030 is not used for this.
   - Stale-library restarts (0037) and the reboot plan keep working in both modes. In watch
     mode the reboot plan installs nothing: it still reboots when the host says a reboot is
     required or a newer kernel is installed (for example one `unattended-upgrades`
     installed), with no package to install first.
4. **A busy package system.** In both modes, a busy dpkg or apt lock is usually the host's own
   updater at work. It gives a quiet row with the new status `apt_busy`, which is in neither board
   list and is not counted by the `did_not_run/<host>` alert source (0061). It is not `lock_busy`,
   which means the autohotfix host lock was busy. The second busy plan in a row on a host, or the
   third in 24 h, is written as `did_not_run` instead and alerts as before. A successful plan
   resets the count.
5. **Alerts.** Two sources are added to 0061, and its priority gains one value.
   - `apt_security/<host>` is open while the host has at least one pending security update, in
     either mode, that did not apply. It reads the host's newest COMPLETED apt plan, not the
     newest run: apt plans at most every 3 h, and the runs between carry only a cadence `wait`
     row, which must not read as "nothing pending". Reboot-work packages count; the alert clears
     when the package is installed, not when the host reboots. One alert per host lists the
     packages, titled `<n> security updates pending on <host>`.
   - Its priority is `high`, and `urgent` when any listed package is a priority package (r2).
     It repeats under the existing 23 h rule and sends RECOVERED when no security update is
     pending. It fires even when `unattended-upgrades` will install the update within hours; it
     then clears itself. An update autohotfix applies in the same run never alerts. Regular
     updates never alert.
   - `apt_unoffered/<host>` is open while a vulnerability has a fix that the host's apt sources do
     not offer (0064 r7). One alert per host lists the ids, priority `high`.
   - `urgent` is a new priority: ntfy priority 5, webhook field value `urgent`. Email subjects
     carry no priority, so urgent mail gets the header `Importance: high` and keeps its subject.
   - The mode notice of r1 is a new event kind `notice`: delivered once, never repeated, never recovered.
6. **Board.**
   - The host page shows the mode line (`unattended-upgrades: on (next run <time>)` or
     `off: autohotfix installs apt updates`), the counts of pending security and regular updates,
     reboot required, newer kernel installed, stale services, and the count of advisories that
     have no known fix.
   - The Hosts overview shows the mode as a small badge and counts security updates in its update columns.
   - What applies by itself (by autohotfix or by `unattended-upgrades`) stays in the automatic
     list and what needs a person stays in the needs-you list: existing lists, no new list.
     `apt_busy` and `lock_busy` rows stay out of both.

## Non-goals

- Configuring, enabling, repairing or disabling `unattended-upgrades`.
- Rebooting on behalf of `unattended-upgrades`; the reboot plan (0035) is unchanged.
- Package managers other than apt on Debian and Ubuntu.
- Changing install mode: a host without `unattended-upgrades` behaves as before.

## Anti-goals

- Two writers: autohotfix installing a package on a host where `unattended-upgrades` is on.
- An alert flood: hundreds of unfixed advisories paging every host (0064 r7).
- A check that could not run reading as "nothing pending" or "no vulnerabilities" (0021).
- Sending anything new off the appliance beyond the ecosystem, package name and version (0064 r2).

## Amendment 2026-12-22: an index that was not fully refreshed

`apt-get update` exits 0 when a repository cannot be fetched and keeps the old index. Such a
refresh is recorded as not ok. The plan continues, so one broken third-party repository does not
stop the other updates, but the host gets a `did_not_run` row, the refresh does not start the 3 h
wait, and an `apt_outcome` is written only when something is pending: an empty list from an old
index never clears an alert.

## Alternatives

- A separate watcher in the 5-minute sample job (0056). Fresher, but a second copy of the apt
  parsing and apt simulations in a job meant to stay cheap. Rejected: one code path in the apt
  plan decides who installs, so the board's label cannot disagree with what happens.
- Falling back to install mode when the mode is unknown. Rejected: it could make two writers.

## Tests

- r1: each of the three facts false gives install mode; all true gives watch mode; `apt.enabled: false` gives watch mode.
- r1: a probe that cannot run gives `did_not_run` with the why `could not tell whether unattended-upgrades is on`, and nothing is installed.
- r1: a mode change writes one ledger row and one notice; a later pass sends no second one.
- r2: a candidate offered by `noble-updates` and `noble-security` is security; one offered only by `noble-updates` is regular; an unreadable field is `security: unknown`.
- r3: in watch mode nothing reaches `place()`, `apply_apt` or `rollback_apt`, and the target's package list is unchanged.
- r3: a security row is `needs_you` after the timer's next trigger plus 1 h, and after 48 h when the timer cannot be read.
- r4: one busy plan is `apt_busy` and not counted by `did_not_run/<host>`; the second in a row is `did_not_run`.
- r5: a cadence `wait` run does not recover `apt_security/<host>`; a priority package makes it `urgent`.
- r6: the host page shows the mode line, and the Hosts overview the badge.
