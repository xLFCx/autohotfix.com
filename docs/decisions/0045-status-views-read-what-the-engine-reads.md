<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0045 Status views read what the engine reads

Status: accepted (op 2026-11-24) · Area: E. Timing / G. Reporting

## Decision

Every view that tells a person whether something is held, paused or blocked (the CLI `list`
and `status` commands, any `explain` output, the board) gets its answer from the SAME function
the engine calls to make that decision. A view never re-derives the answer from one of the
sources on its own.

## Why

When a control has more than one source (for example a pause that can come from the config
OR from a ledger row), a view that reads only one of them reports "not paused" or "gone"
while the engine is still refusing to run. The operator then expects work to happen that
will not happen, or lifts something that was never in force. A status view that disagrees
with the engine is worse than no view.

## Rules

1. One reader per control. The engine's reader (e.g. "why is this host paused") returns every
   source that applies, and every view calls it.
2. A view lists each live source separately and names it (config vs ledger), so the person
   knows where to lift it.
3. A source that cannot be read is "cannot tell", never "not held / not paused".
4. A command that lifts a control says which source it lifted, and refuses with a clear
   message when the only live source is one it cannot lift (a config pause is lifted by
   editing the config, not by the ledger command).

## Tests

- A pause present ONLY in the config appears in `pause list` (today it does not).
- A pause present only in the ledger, and one present in both, appear once each with their source.
- `pause release` on a config-only pause refuses with the config hint, not "no open pause".
- For every control with a view: the view and the engine agree on a fixed set of states
  (generated, not hand-picked).

## Known instance at draft time

`pause list` reads ledger pauses only; the engine's `paused()` also honours `paused_until`.
