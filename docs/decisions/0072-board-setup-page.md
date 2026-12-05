<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0072 Board setup page

Status: accepted (op 2026-11-29) · Area: I. Onboarding

## Decision

The board shows where onboarding stands: what this appliance discovered, what it imported, the
configured hypervisors and what each host still needs. Slice 1 is read-only.

## Why

Onboarding needed a shell. The op approved showing the customer's own addresses in the
customer's own dashboard, with a one-click mask, because the address is what a person acts on
when choosing hosts to import.

## Rules

1. **The page.** `GET /setup`, read-only (0068 r1). It has four sections, Discover, Import,
   Hypervisors and Next steps, and each shows the exact CLI command to run next.
   - (amended 2026-11-30, op: `/setup` gains one write form, the import form of 0073. The page itself stays read-only: `GET /setup` writes nothing.)
   - (amended 2026-12-01, op: `/setup` gains a second write form, the hypervisor connection form of 0074. `GET /setup` stays read-only and makes no live hypervisor call.)
   - (amended 2026-12-01, op: `/setup` gains a third write form, the safety-net choice of 0075. `GET /setup` stays read-only and makes no live call.)
   - (amended 2026-12-01, op: `/setup` gains the Discover scan form and an Inventory section, both unmasked only and only with the serve flags of 0073 r1 (0076 r2, r3). `GET /setup` stays read-only and makes no live call.)
2. **Only this environment's addresses.** Every address shown comes from this appliance's own
   state DB (its own `discover` scans and `import` runs, 0052, 0053) or from its live config.
   Nothing ships preloaded. No address of the developer's or vendor's own networks is in any
   shipped file (the source tree's commit gate rejects them). When remote support is built, its
   vendor endpoints never appear on the board.
3. **Addresses shown.** On `/setup` only, discovered, imported and failed-import addresses,
   scanned CIDRs, MACs, host-key fingerprints and hypervisor addresses are shown as they are,
   escaped and never address-redacted. Free text on `/setup` is still redacted (0068 r7), and
   every other page is unchanged.
4. **Mask.** One link switches to `/setup?mask=1`, and another switches back. Masked, each
   distinct address becomes `addr-N`, each CIDR `net-N/<prefix>` and each MAC `masked`, numbered
   in sorted address order. No address, CIDR or MAC remains in the page. The mask applies to
   the page it is on; a new visit to /setup starts unmasked.
5. **Cannot tell.** A ledger payload or stored row not shaped as the engine writes it gives
   HTTP 503 (0068 r6).
6. **No live calls.** The page never connects to a host or a hypervisor.
7. **Address-named ids (r7).** A host or hypervisor id that contains an address (`h-192.0.2.10`)
   is shown as written on every other page, so the `/setup` mask cannot hide it there. `/setup`
   therefore has a Names section listing each such id with a warning to rename it in the
   config, and `autohotfix board serve` prints the same warning on stderr at start. The board
   warns and still serves: on 2026-11-30 the op chose "warn" over "refuse to start" and over
   "mask ids everywhere". Masked, the Names section shows each id with its `addr-N` label, and
   the one-shot message banner at the top of the page follows the mask too.
   An id contains an address when it holds an IPv4 dotted quad anywhere, or its own configured
   addr (or hypervisor url host) case-insensitively when that addr is 3 or more characters; an
   id exactly equal to its own addr is not flagged. The mask (r4) is wider than the warning: it
   covers every configured non-IPv4 address (host addr, hypervisor addr, url host) inside any
   id, so another host's hostname in an id is hidden too, and an id equal to its own hostname
   shows as `addr-N` when masked.

(amended 2026-12-05, launch review B3 / r6: `/setup` gains a Host access section when the serve flags are on or a host is cut off. It lists each host's address, the address its key allows and its pinned host key types. For every imported host it shows the exact line to paste by hand (a cut-off host: one per address the appliance has now; otherwise the address its line allows), and a host seen through NAT reads "through NAT: not checked" (fix round 1, I1/I3). This machine's addresses are cached for 10 s (M5). It holds the Re-key form (0073 amendment) and one Forget host key form per pinned address (0069 amendment). It is unmasked only; masked it says "unmask to see host access". `GET /setup` stays read-only and contacts no host: it reads only this machine's addresses (`ip -j addr`).)

(amended 2026-12-05, launch review B8: with the serve flags and a config version, `/setup` has an Alert channels section. Each channel shows its name, its kind and its secret state (stored, missing or not needed), never its target or secret, with Send a test alert and Remove. The add-or-replace form has a secret input that never has a value. Without the flags, `/setup` is unchanged.)

## Tests

- Masked, no address appears.
- Unmasked, a configured host's address shows with its id on `/setup` and stays redacted
  elsewhere.
- A malformed ledger payload gives 503.
- A fresh install shows the discover command.
- The DB file is unchanged after the page is served.
- The Names section lists address-named ids, is absent for clean names, and is masked.
- The message banner follows `?mask=1`.
