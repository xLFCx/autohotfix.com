<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0048 Safety nets before risky changes

Status: accepted (op 2026-11-26) · Area: D. Failure and rollback

## Decision

A risky apt change (0036) and every reboot or container restart need the host's safety net first.
`pre_risky: "snapshot"` or `"backup"` takes that net; `"none"`, set explicitly, takes nothing; a
host with no `hypervisor` block is `needs_you`. The appliance proves it is acting on the right
guest before it takes, prunes or reverts anything.

## Why

A package-based rollback (0046) cannot undo everything a package did. A hypervisor snapshot or
backup can, but only if it was taken of the guest the host really is, with room to spare, and is
not deleted while a person may still need it.

## Rules

1. **Identity first.** The backend must find the guest by its configured id (Proxmox also checks
   the configured `node` and `guest_type`: "guest 101 is on pve2, config says pve1"). At least one
   MAC the backend reports must equal a MAC the target reports. Otherwise `needs_you` "guest \<ref>
   does not match host \<id>: \<why>" and nothing touches the guest.
2. **Snapshot capability.** Proxmox: every disk must sit on a snapshot-capable storage (`zfspool`,
   `lvmthin`, `rbd`, `btrfs`, or a qemu `qcow2` volume on `dir`/`nfs`/`cifs`). The disks that
   count are, for qemu, `scsiN`/`virtioN`/`sataN`/`ideN`/`efidisk0`/`tpmstate0`, excluding
   `media=cdrom` and `none`; for lxc, `rootfs` and `mpN`. Otherwise `needs_you` "disk \<key> on
   \<storage> (\<type>) cannot be snapshotted; use pre_risky backup". VMware and Hyper-V are always
   capable, except that a VMware VM with independent or RDM disks is `needs_you` "VM has
   independent/RDM disks that a snapshot does not cover".
3. **Space**, checked at plan time and again just before the take. A snapshot needs
   `free >= max(2 GiB, 10% of the guest's disk bytes)` per storage. A Proxmox backup needs an
   active `backup_storage` with `backup` content and `free >= the sum of all disk sizes`. A
   shortfall is `needs_you` "not enough space on \<where>: \<free> free, needs \<need>".
4. **Names.** A snapshot is `autohotfix-<YYYYMMDD-HHMM>-<h8>` (UTC, `h8` = first 8 hex of the
   sha256 of the change tag, at most 40 characters). A backup is the volid Proxmox reports. The
   ledger row `safety_net` {host, tag, kind, ref, where, backend, guest, conn, incomplete} is
   written after the take ends and before `change_started`. `conn` is the `hypervisors[].id`.
5. **A failed or timed-out take is a refusal before any write** (did_not_run, 0024, 0047). A
   timed-out take is recorded `incomplete: true`, so prune removes whatever was created.
6. **Prune** runs in each host pass after its changes. A net is deleted when its change's result
   is `passed` with `all_checks_ran` and is older than `global.snapshot_retention_h`, or when the
   net is `incomplete`. It is kept when the change is needs-human, its rollback failed, the host
   has an open hold, or no result row exists; a kept net is a `needs_you` row naming the revert
   command. A failed delete is did_not_run and retried. The appliance's apt rollback copies
   older than the retention period are deleted on hosts with no open hold or needs-human.
7. **Revert (0027)** is only `autohotfix revert apply`, run by a person, with `--confirm <name>`.
   It states what is lost (everything written since the snapshot), accepts only nets this
   appliance recorded and has not pruned, and opens a host hold "reverted to snapshot \<name>;
   verify, then `hold release`". Proxmox backups are restored by hand in Proxmox.
8. **Prune and revert rebuild the backend from the current config** connection named by `conn`.
   If that connection is gone, or the host's configured guest id differs from the row's `guest`,
   revert refuses ("config changed since the snapshot: ...") and prune leaves the net as a
   `needs_you` row. Nothing ever acts on a guest whose identity it cannot re-prove.

## Tests

- A MAC mismatch, a wrong node or an unsnapshottable disk is `needs_you` and nothing is taken.
- A shortfall at plan time, and one that appears just before the take, both refuse.
- A timed-out take leaves an `incomplete` row and prune removes it.
- Prune keeps a net for a needs-human change, a held host or a missing result row.
- Revert refuses without `--confirm`, for a pruned net, and when `conn` or the guest id changed.

## Addendum: intent rows and pruning them (2026-11-26)

Right before a take, `run` writes a `safety_net_intent` row: the ruling-A payload with the
ref and place the backend predicts, always `incomplete: true`. Only prune reads it. An intent
with a `safety_net` row for the same host and tag is superseded and ignored; that row governs
the net, so a completed net of a needs-human change is kept although its intent says
incomplete. An intent with no `safety_net` row and no `safety_net_pruned` row for its tag is an
orphan: prune deletes it by its predicted ref (already absent is fine) with reason
`incomplete`. A complete `safety_net` whose tag has no `change_started` row (the start record
failed after the take, so nothing was sent) is pruned at once like an incomplete one.
`safety_net_pruned` is written only after the delete returned. While the host has an open
hold, prune deletes nothing at all, not even incomplete or orphan nets: each is a `needs_you`
row, pruned after `hold release`. A failed change's net becomes prunable once its needs-human
was acknowledged after its result row; the retention period then counts from the ack. A guest
that the backend no longer finds is recorded as `safety_net_lost` with the config fingerprint
[connection id, node, guest id] and stays a `needs_you` row; prune does not try that net again
while the configured fingerprint is the same. A changed fingerprint gets one new attempt (a
second failure records the new fingerprint). A `needs_human_ack` of the tag after the lost row
closes it: no row and no delete afterwards.

## Amendment 2026-12-22: the window and the stops are read again after the take

A backup may take an hour. Once the net is recorded and before `change_started`, a risky apt
change and a reboot or container restart read the kill switch, the breaker, the pause, the hold
and their window (deploy or reboot) again. Any of them set, unreadable or closed refuses the
change like a failed take: nothing is sent, `did_not_run` with `refused_before_write`, and prune
removes the net, which has no `change_started`. A reboot run with `--outside-window` skips only
the window.
