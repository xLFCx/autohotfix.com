<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0049 Reboots: reasons, verify and fallback

Status: accepted (op 2026-11-26) · Area: D. Failure and rollback

## Decision

A reboot is a change like any other: it has a reason, a window, a net (0048), a proof that the host
came back as expected, and a way back when a new kernel does not.

## Why

A reboot is the one change whose failure takes the host away. It must be recorded, verified by what
the host reports after it, and never started when the way back is not available.

## Rules

1. **Reasons** (one row per host, tree `reboot`, name `reboot`, why = the reasons joined): pending
   `reboot_work` packages; `/var/run/reboot-required`; the running kernel is not the newest
   installed; stale core units or pid 1.
2. **By host kind.** A Proxmox node is `needs_you` "Proxmox node: migrate or shut down its guests,
   then run: apt-get install \<exact pkgs>; reboot". A Proxmox LXC guest gets a container restart
   through the API; kernel or bootloader packages inside a container are `refused` "kernel packages
   have no effect in a container; exclude them". Everything else is a reboot.
   - (amended 2026-11-27 (plan 9 final review): the config alone decided "container", so an LXC
     host with no hypervisor block ran `linux-version`, got rc 127 and was `did_not_run` on every
     run. The boot facts now also run the fixed read-only probe `systemd-detect-virt --container`
     (rc 0 naming the type = a container, rc 1 with `none` = not one, anything else, rc 127
     included, = the probe failed, 0021). The newest-kernel probe is skipped when the config says
     lxc or the target says container, and a detected container is treated as an LXC guest here
     (no kernel reason; `reboot_work` packages `refused`). With no hypervisor block its row is
     `needs_you` (no net, 0048); under watch it is `watch` (0058).)
3. **By `host.reboot`.** `never` is `refused` "reboot is never for this host". `ask` is `needs_you`
   "reboot needed (\<reasons>); run `autohotfix reboot --host <id> --by ... --reason ...`".
   `allowed` is automatic only inside the reboot window.
4. **Groups (0031).** After all host passes the run picks ONE group (`host.reboot_group`, else the
   host id): the one with the earliest-seen reboot row, a waiter older than 72 h first. Up to
   `global.reboot_parallel` hosts of it reboot one after another, each verified before the next. A
   failure stops the group; other groups are `queued` "one reboot group per run". A host with a
   failed or held change this run is skipped.
5. **The change.** Precheck (window, facts, unit states, fallback available); net; `change_started`
   lane `reboot`; exact-version install of the pending `reboot_work` packages (a failure rolls the
   apt change back and does not reboot); `systemctl reboot` (rc 0, an unreachable target or a
   timeout all count as sent); wait up to 900 s for a different boot id, polling every 5 s; verify
   the running kernel is the expected one, `reboot-required` is gone, every previously active unit
   is active with its ports and health, and no stale core unit remains.
6. **Fallback (0028)**, only when a new kernel booted and verify failed: boot the previous kernel
   once through GRUB, wait, verify that kernel and the units. The outcome is failed and needs-human
   either way, with `rollback` ok or failed.
7. **The fallback must be possible before the first reboot** when a new kernel will boot: GRUB
   must support `next_entry` and have an entry for the running kernel. Else `needs_you` "no
   previous-kernel fallback (GRUB next_entry not available); reboot by hand".
8. **No answer within 900 s** is failed, `all_checks_ran` false, a host hold, needs-human, the net
   kept, and the reason names the revert command.
9. **Container restart:** net; `change_started` lane `restart_ct`; the API restart and its task;
   wait up to 900 s for a changed init start time; verify units. Ledger kinds `change_reboot` and
   `change_restart_ct`.
10. `autohotfix reboot --host <id>` runs the change now; outside the reboot window it needs
    `--outside-window`, recorded with `--by` and `--reason`.

(amended 2026-12-05, launch review B8: r10's command has a board button, Reboot now on the host's page, for an approved host whose `reboot` is not `never`. It calls the command's own function (`_cli_reboot.reboot_one`) with the board's keys, known_hosts and secrets dir, and "outside the reboot window" stands for `--outside-window`. The person's waivers add `via: board`. A host that is not approved, has `reboot: never`, or is outside its window without the choice is refused before anything runs. It runs in the background, since a reboot waits up to 900 s; the outcome replaces the page's message. The host page also proposes `reboot` and the reboot window (0060).)

## Tests

- Each reason alone raises a row; a Proxmox node and a container take their own paths.
- `never`, `ask` and `allowed` inside and outside the window.
- Only one group reboots per run; a failure stops it; a 72 h waiter goes first.
- A new kernel whose verify fails falls back, and the result is failed and needs-human.
- A missing fallback refuses before the first reboot; a silent host is held with its net kept.
