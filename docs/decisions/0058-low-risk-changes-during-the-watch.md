<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0058 Low-risk changes during the watch

Status: accepted (op 2026-11-27) · Area: I. Onboarding

## Decision

A host that is imported but not signed off gets only changes that need no pickup.

## Why

Between import and sign-off nobody has confirmed how a host's services pick up an update. Changes
that touch no running unit cannot disturb it, so they may go ahead; everything that restarts,
reloads or reboots waits for a person. The rows stay visible as `watch`, with the reason.

## Rules

1. A host is **under watch** when `approved: false` and `low_risk_during_watch: true`. `run` plans
   it like an approved host and then narrows the plan. A host with `approved: false` and the
   toggle off is still skipped.
2. **pip/npm.** A row is allowed only when ALL of these hold:
   - its tree is enabled;
   - the tree's config `units` is empty;
   - the host's newest inventory document is at most 7 days old;
   - both its trees and services sections passed;
   - it lists the tree in `importers` with no unit.
3. **apt.** Only rows with the `auto` verdict are allowed (not risky class, ships no unit, has a
   rollback copy, not reboot work, not `pulls_in`).
4. **Never.** These are never allowed during the watch: risky apt, stale-library restarts, reboot
   work and reboots. The host's reboot need is dropped.
5. **Disallowed rows.** Every disallowed row becomes status `watch` with `why` =
   `"waits for sign-off: <reason> (decision 0058)"`, where `<reason>` is one of:
   - `"tree has an importing unit"`;
   - `"no recent inventory"`;
   - `"inventory could not read trees or services"`;
   - `"apt change restarts or needs a net"`;
   - `"stale-library restart"`;
   - `"reboot work"`.
6. **Unchanged.** Every other gate applies as before: locks, pause, hold, kill switch, breaker,
   needs-human, release age and the fair queue. A `watch` row is never did_not_run.
   - (amended 2026-11-28 (plan 10), r6 (new): a row shown as `watch` does not start its 0030 waiting
     clock. Its clock starts at the first run that can apply it.)
7. **Status views.** `explain` and status views (0045) show `watch` rows with the same why.

(amended 2026-12-05, launch review B8: the host's board page shows `low_risk_during_watch`, one sentence on what turning it on does, and a button that proposes the other value (0060). The loader's default is unchanged here.)

(amended 2026-12-05, launch review B7, ruling R2: `low_risk_during_watch` defaults to `false`, and
an import writes `false` (0053 r7). The default `true` let the 15-minute `run` job patch an
imported host before any person signed it off, against the onboarding text. A person turns the
watch on per host (`proposals add`, or the board's toggle). 0.1.0 was unpublished, so no
existing install relied on the old default; a config that sets the value keeps it.)

## Tests

- A tree with no units and an inventory that agrees is applied.
- A tree whose config has no units but whose inventory shows an importer waits.
- No inventory waits.
- Risky apt waits and auto apt is applied.
- A host under watch never reboots and never restarts stale units.
- A host with the toggle off is skipped.
- A host with no `low_risk_during_watch` loads with it off, and an import writes it off (B7).
