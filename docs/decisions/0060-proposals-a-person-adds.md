<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0060 Proposals a person adds

Status: accepted (op 2026-11-27) · Area: I. Onboarding

## Decision

The values the appliance never proposes by itself are added as `person` proposals and approved
like any other.

## Why

Sign-off, the watch toggle, a host's hypervisor, windows and reboot settings are choices only a
person makes. They still go through the validated loader and the proposal ledger (0042), so every
config change keeps one path, one audit trail and one stale-version check.

## Rules

1. **The command.** `proposals add --state --config-dir --by --path P (--value JSON | --value-file
   F) [--reason R]`. It runs the full validated loader (0042) on the current config with the value
   applied. A value that would not load is refused with the loader's failure, and nothing is
   recorded.
2. **Allowed paths only:**
   - `hosts[<id>].approved` (a bool);
   - `hosts[<id>].low_risk_during_watch`;
   - `hosts[<id>].hypervisor`;
   - `hosts[<id>].windows`;
   - `hosts[<id>].reboot`;
   - `hosts[<id>].reboot_group`;
   - `hypervisors[<id>]` (inserts the whole connection, or replaces the one with that id).
   - (amended 2026-11-27 (plan 9 final review), confirmed by the op 2026-11-27: inventory proposes a
     unit with no precheck, and 0016 refuses a restart pickup without one, so after sign-off
     every tree with a unit was `refused` and nothing could set the precheck. Also allowed:
     `hosts[<id>].units[<name>].precheck`, `.pickup` and `.health`, where `<name>` has the
     config's unit-name shape and names a unit the host already defines. The full loader (r1)
     and the secret scan (r3) apply to them as to every other path.)
   - (amended 2026-11-28 (plan 10), r2: adds `hosts[<id>].apt.enabled`, `hosts[<id>].apt.exclude`
     and `hosts[<id>].apt.origins_off`.)

   Any other path is refused, and `hypervisors` stays forbidden without a selector.
3. **No secrets.** A value whose keys include `token`, `secret`, `password` or `private_key` (at
   any depth) is refused (0044). Secrets live in `--secrets-dir`.
4. **Evidence.** `{base_version, reason}`. `approve` refuses a stale `person` proposal like an
   inventory one.
   - (amended 2026-11-28 (plan 10), r6 (new): `proposals approve` re-checks every `person` proposal
     against r2 (path) and r3 (secret keys) before writing. A failing one is refused (exit 2) and
     stays open.)

(amended 2026-12-05, launch review B8: r2 also allows `global.notify`, the whole channel list (0062). A config with no `global` block gets one when the proposal is applied. The full loader (r1) checks the list, and the secret scan (r3) refuses a channel that carries its secret: a channel's secret stays the `notify-<name>.secret` file (0062 r5). Other `global` paths stay refused. The board's onboarding forms (0069 amendment) make these proposals with the same `person_propose` as `proposals add`, `via: board` in the evidence.)

## Tests

- Approving a host through add + approve makes `run` include it.
- A `hypervisors[x]` insert loads.
- A token in the value is refused.
- A path outside the list is refused.
- A value that would not load records nothing.
