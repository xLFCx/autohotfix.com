<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0075 Choosing the safety net on Setup

Status: accepted (op 2026-12-01) · Area: I. Onboarding

## Decision

When `inventory` matches a Proxmox guest that cannot take a snapshot, it also stores a choice: the
guest, why no snapshot is possible, and the backup-capable storages on the guest's node. `/setup`
lists such hosts and lets the person pick one of those storages or an explicit "none (no safety
net)". The pick becomes a `hosts[<id>].hypervisor` proposal that the person approves on Proposals.

## Why

After 0074 a Proxmox connection is added from the board and `inventory` proposes each host's guest
block by itself (0055), but only when every disk can take a snapshot. Otherwise it writes a note
and drops the match, and the only way out was a hand-written `proposals add`. Op choices
2026-12-01: Setup slice 4 is plan 22; approach A (inventory records the choice, Setup offers it;
no live call, freshness is the last inventory run, and the engine still checks free space before
each backup).

## Rules

1. **Backend data.** `GuestFacts` gains `backup_targets: tuple[Capacity, ...] = ()`.
   - Proxmox fills it from the storage list `guest()` already reads: every storage on the guest's
     node whose content includes `backup`, in API order. Each is
     `Capacity(where=<name>, free=avail, need_snapshot=<sum of the guest's disk sizes>,
     snapshot_ok=<usable>, why=<why not>)`. `usable` means active and holding backups (the
     `backup_capacity` rule). No extra API request is made.
   - VMware and Hyper-V leave it empty. Nothing else reads it.
   - Filling it never raises. A storage with an unreadable field (`avail`, `active`, `enabled`)
     becomes an unusable target with the why `storage <name> reports an unreadable field`. An
     inactive storage, or one that does not hold backups, is unusable with the why `backup storage
     <name> is not active or does not hold backups`. So
     `guest()`, which the engine calls before every risky change, fails in no case where it does
     not fail today.
   - (amended 2026-12-01 (plan 22 final review): a negative `avail` is an unreadable field too,
     an unusable target with the why above, so a stored negative count can no longer hide the
     host's whole row on Setup. Only `backup_targets` changes; the engine's capacity checks do
     not.)
2. **Inventory stores the choice.** In `_hv_match.propose`, on the "no snapshot possible" path
   only (Proxmox kind, exactly one match, identity proven), the hypervisor section gains `choice`:
   `{"guest": {"kind", "cluster", "vmid", "node", "guest_type"}, "name": clean_name(name),
   "why": <the note's why>, "targets": [{"storage", "free", "need", "usable", "why"}]}`.
   - The note text and the "nothing proposed" outcome stay byte-identical. Every proposal
     inventory makes today is unchanged.
   - A `choice` is stored only for reason class `disk`: a non-capable storage type, a passthrough
     disk, or a disk storage missing or inactive on the node. `_pre_risky` returns the facts and a
     reason class for this.
   - Never a `choice` for unreadable facts, an identity mismatch, "the guest reports no disks",
     a match count other than exactly one, a non-Proxmox kind, or the fill-only path (the host
     already has a block for the same guest).
   - (amended 2026-12-01 (plan 22 final review): a backup storage literally named `none` is
     stored as an unusable target with the why `a storage named none cannot be chosen here: use
     proposals add`, so no Setup radio for it can post the "none" pick. The document also keeps
     the host's `addr` as inventory read it; r3 and r4 compare it.)
3. **Setup table.** In the Hypervisors section a sub-table "Choose a safety net" lists each
   configured host whose latest inventory document has `sections.hypervisor.choice`, whose config
   has no `hypervisor` block, and that has no open `hosts[<id>].hypervisor` proposal.
   - Per host: host id; guest name and `vmid` on `cluster`/`node`; the why; the inventory time;
     and a form with one radio per target (`<storage> — <free> free, <need> needed`) plus "none
     (no safety net)", then `by`, `reason` and a "Propose" button. Nothing is preselected.
   - An unusable target is shown `disabled` with its why. A usable target with free < need shows
     "not enough free space now" and stays selectable: space changes, and the engine re-checks.
   - Masked view: the rows are listed (names through the text rules) with no form, and say
     "unmask to choose", because the form must post the raw host id and storage name, which may
     embed an address.
   - This slice changes `/setup` with or without the serve flags of 0073 r1: the form carries no
     secret and needs none of them. `GET /setup` stays read-only and makes no live call.
   - (amended 2026-12-01 (plan 22 final review): a host is listed only when that document's
     `addr` is the host's current address (both through `config.addr.canonical`; a stored value
     that is not a string never matches) and the stored guest's `cluster` is the id of a
     configured `hypervisors[]` entry of kind `proxmox`. So a host re-pointed since inventory, or
     whose connection was removed, is not listed, and with no connection at all there is no
     "Choose a safety net" table. The form also posts a hidden `at`: the document's time as ISO,
     exactly as `latest_with_time` gives it.)
4. **Action `safety_net`.** Fields `host`, `choice`, `by`, `reason` (and `at`, as amended below).
   `_BACK` admits `/setup`.
   - HTTP 400 naming the field: a bad field shape, a host not in the config, or bad `by`/`reason`
     (0069 r3).
   - 303 refusal with a message naming the reason, nothing written:
     - the host already has a `hypervisor` block: `host <h> already has a safety net`;
     - an open `hosts[<id>].hypervisor` proposal exists: `a safety-net proposal for <h> is already
       open`;
     - the latest inventory document has no `choice`: `no safety-net choice for <h>: run
       inventory`;
     - `choice` is not `none` and not a stored target with `usable` true: `storage <s> is not a
       usable backup storage for <h>`.
     - (amended 2026-12-01 (plan 22 final review), further refusals, nothing written:)
       - the document's `addr` is not the host's current address (compared as in r3), or the
         stored guest's `cluster` is not a configured `proxmox` connection: `no safety-net
         choice for <h>: run inventory`;
       - the posted `at` differs from the latest document's time: `inventory changed since the
         page was loaded; reload Setup`. `at` is a required field (400 naming `at` when it is
         missing or not an ISO time with seconds, optional microseconds and a numeric offset);
       - the pick is `none` and a stored target is named `none` (r2): `storage none is
         ambiguous here: use proposals add`.
   - Value: the stored guest fields plus `{"pre_risky": "backup", "backup_storage": <choice>}`,
     or `{"pre_risky": "none"}`, which has no `backup_storage` key. It is validated through
     `_hv.guest`, then `person_propose(path="hosts[<id>].hypervisor", via="board")`.
   - Message: `safety net for <host>: proposal #<p> (backup to <storage>|none); approve it on
     Proposals`. Host ids and storage names only, through `redact.free`; no address.
   - No ledger row: as for `sign_off`, the proposal is the record.
5. **README.** The README's Setup section gains "Choosing a safety net". The inventory note text
   stays byte-identical (r2); the README, not the note, points to Setup.
   - Spec §6's "inventory note text points to Setup" is superseded by r2.
6. **Scope.** Proxmox only. Not in scope: VMware and Hyper-V (their only alternative is "none",
   left to the CLI); changing the net of a host that already has a `hypervisor` block, including
   switching a snapshot-capable guest to backup; a live Proxmox call from the board for this;
   re-running inventory from the board; choosing more than one storage.
   - A safety net is never turned off without the person explicitly picking "none" (0055 r2 as
     amended).
   - No storage is offered that is not on the guest's node, not active, or does not hold backups.
   - No proposal for a guest other than the one inventory matched for that host.
   - No address on any page but unmasked `/setup`, or in a message or log line.
   - No change to the CLI's output, to the proposals inventory already makes, or to the engine's
     run-time capacity check.

## Tests

- Proxmox `guest()` fills `backup_targets` from the same storage list (no extra request),
  usable/why per the `backup_capacity` rule; VMware and Hyper-V stay empty.
- Backend: a backup storage with a non-numeric `avail`/`active`/`enabled` is an unusable target
  with the why of r1, and `guest()` does not raise because of it.
- Inventory: the no-snapshot path stores `choice` with the guest, why and targets, keeps the note
  and proposes nothing; no `choice` for 0 or 2 matches, unreadable facts, non-Proxmox kinds, or
  the fill-only path; every existing inventory test is unchanged.
- Setup: the table lists exactly the eligible hosts; unusable targets are disabled; nothing is
  preselected; the masked view has no form and no address; a host with a block or an open
  hypervisor proposal is not listed; nor one re-pointed since inventory or whose connection was
  removed; with no connection there is no table; the form's `at` is the document's time
  (amended 2026-12-01).
- Action: a bad field shape, an unknown host or bad by/reason is 400 naming the field; a host
  with a block, an open proposal, no stored choice, an unknown or unusable storage is a 303
  refusal; all write nothing. `none` gives `pre_risky: "none"` with no storage; a storage gives
  `backup` plus `backup_storage`; the value loads through the validated loader after approval; the
  next inventory run keeps it (fill-only) and proposes nothing new for that host. A re-pointed
  host, a removed connection, a stale or missing `at` and an ambiguous `none` are refused, writing
  nothing (amended 2026-12-01).
- CLI tests are unchanged and green.
