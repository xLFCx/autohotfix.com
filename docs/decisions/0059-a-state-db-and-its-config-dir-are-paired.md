<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0059 A state DB and its config dir are paired

Status: accepted (op 2026-11-27) · Area: A. Foundation

## Decision

A state DB is only ever used with the config dir it was made with.

## Why

The state DB holds the ledger, locks and proposals that belong to one config history. Running it
against another config dir (a swapped `--state` or `--config-dir`) would apply that history's
decisions to the wrong hosts. A random id written on both sides makes a mix-up a refusal before
the store opens.

## Rules

1. **Creating the pair.**
   - `init --state S --config-dir C` makes a random id `st_<32 hex>`. It writes it into the
     `state_init` row and creates `C/state-id` (0600, `O_EXCL`, one line).
   - It refuses when C already has a config version or a `state-id` ("config dir C belongs to
     another state DB: use its --state").
   - The import's bootstrap (v1) does the same when C has no `state-id` and S has none yet. Its
     `config_bootstrap` row records the id.
2. **Checking the pair.** `check_state(S, C)` adds the pairing check for every command that takes
   both:
   - both ids present and equal: OK;
   - both present and different: refused ("state DB S is paired with another config dir");
   - exactly one present: refused, naming which one is missing;
   - neither present (a pre-plan-9 pair): accepted.
3. **Adopting a legacy pair.** `autohotfix pair --state S --config-dir C --by` adopts a legacy
   pair. It works only when neither has an id: it writes both, and records a `state_paired` row.

## Tests

- `init` beside an existing config refuses.
- A swapped `--state` refuses before the store opens.
- A legacy pair runs, and `pair` adopts it.
- One side missing refuses.
