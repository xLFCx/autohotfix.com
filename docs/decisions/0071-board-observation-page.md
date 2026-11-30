<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0071 Board observation page

Status: accepted (op 2026-11-29) · Area: I. Onboarding

## Decision

The board shows each host's observation and the hour-of-day scores that its window proposals come from.

## Why

A person approves a window proposal (0057 r6). They should see the data behind it without a shell. The page shows exactly what `observe propose` computes, so the two never disagree.

## Rules

1. **The page.** `GET /observation` shows every host in the config, sorted by id, read-only (0068 r1).
2. **Status.** Per host, the `observe status` fields: period start and end, samples got and expected, coverage, last sample, last error, complete yes/no, and the last propose refusal. A host never observed shows "not observed" and the `autohotfix observe start` command.
3. **Strip.** 24 cells, hour 00–23 in the host's `windows.tz`, from the same rows and functions as 0057 r1–r2. A covered cell shows its score to one decimal and a shade from 0 to 5. An uncovered cell shows "–", and its reason is listed as text under the strip.
4. **Windows.** The config's current windows; the windows the data gives so far (0057 r3–r4), labelled a preview, or the refusal text (0057 r5); the chosen block's cells and the reboot hour marked in text. An open `observe` proposal at `hosts[<id>].windows` shows its value and links to `/hosts/<id>`.
5. **Cannot tell.** A stored hour gives HTTP 503 (0068 r6) when the sums `load_per_core_sum` and `job_seconds` are not non-negative finite numbers, when the other sums, `jobs_samples` or a `missing` count are not integers 0..2**53, or when `missing` is not a map of section to count. Float sums are finite and ≥ 0, and a score that is not finite is also cannot tell. A period whose length is not 1–720 hours is also cannot tell.
6. **Text.** 0068 r7 applies. Only aggregates are shown, never request content, clients or addresses (0056).

(This supersedes the parent spec §8 "hour-of-week" for v1: the windows are chosen by hour of day.)

## Tests

- The strip equals what `observe propose` computes for a fixed 48 h data set.
- An uncovered hour shows its reason.
- A malformed stored hour gives 503.
- No address appears on the page.
- The DB file is unchanged after the page is served.
