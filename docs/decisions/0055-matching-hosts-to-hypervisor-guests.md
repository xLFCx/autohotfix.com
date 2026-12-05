<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0055 Matching hosts to hypervisor guests

Status: accepted (op 2026-11-27) · Area: I. Onboarding

## Decision

A host is matched to a hypervisor guest only by evidence a person can check, and a match becomes
config only when a person approves it.

## Why

A safety net (0048) of the wrong guest is worse than none. A name or a guess is not evidence; a
MAC or a guest-agent IP that both sides report is.

## Rules

1. **Evidence.** A MAC equal on both sides (the host's MACs from import or inventory, or the
   neighbour table; the guest's from its config), or a guest-agent-reported IP equal to the host
   addr. MACs are normalised lowercase with colons.
2. **One match.** Exactly one guest matching gives a proposal at `hosts[<id>].hypervisor` with the
   kind's fields (0050 r3), `pre_risky: snapshot` and `backup_storage: null`, but only when every
   disk's storage is snapshot-capable. Otherwise nothing is proposed for `hypervisor`, and the
   inventory notes that the guest was matched, that no snapshot is possible and why, and that the
   person adds the block by hand with a backup storage or `pre_risky: "none"`. A block the
   operator already wrote for the same guest is kept as it is.
   - (amended 2026-12-01, op: on the disk-reason path (a non-capable storage type, a passthrough disk, a disk storage missing or inactive on the node) the inventory also stores a `choice` for Setup, defined in 0075. The note and the "nothing proposed" outcome are unchanged.)
   - (amended 2026-11-27, controller ruling in the final review, confirmed by the op 2026-11-27:
     the rule proposed `pre_risky: "none"` when no snapshot was possible, so approving an identity
     match silently allowed risky changes with no net. Was: "`pre_risky` is `snapshot` when every
     disk's storage is snapshot-capable, else `none` with evidence "snapshot not possible: \<why>;
     choose a backup storage".")
3. **Zero or several.** No proposal; the inventory notes "no guest matched" / "several guests
   match: ...".
4. **Read-only.** Listing guests is read-only (`Backend.list_guests`). A listing failure skips
   matching with its reason; it never blocks the inventory.

## Tests

- One MAC match proposes the Proxmox fields.
- A match with no snapshot possible proposes nothing and notes why (r2 as amended).
- Two guests sharing a MAC propose nothing.
- An agent-IP-only match.
- A listing error leaves the trees and units proposals intact.
