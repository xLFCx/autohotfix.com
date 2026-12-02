<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0057 Window proposals from observation

Status: accepted (op 2026-11-27) · Area: I. Onboarding

## Decision

When a host's observation period is complete, the quietest daily hours become proposed deploy and
reboot windows.

## Why

A window should sit where the host is least used, and that is only known from data. The proposal
is a config proposal like any other (0042), so a person still approves it. A bucket without
enough samples is never trusted, and a block with a gap in coverage is never chosen.

## Rules

1. **Buckets.** The host's `observe_hours` rows since `period_start` are put into 24 hour-of-day
   buckets, by each UTC hour's local hour in the host's `windows.tz`.
   - A bucket is **covered** when it holds at least 12 samples.
   - Only a covered bucket has a score. An uncovered one is never quiet.
2. **Score.** Per bucket, five means:
   - requests per counted sample (`requests_total / requests_samples`);
   - established connections per sample;
   - load per core per sample;
   - sessions per sample;
   - job seconds per hour.

   Each mean is divided by its maximum over the covered buckets (0 when that maximum is 0). The
   score is the sum, from 0 to 5.
   - (amended 2026-11-27 (plan 9 final review): "per sample" is per GOOD sample of that section:
     connections, load and sessions divide by `samples` minus the hour rows' `missing` count of
     their section, so a section that failed in busy hours never reads as quiet. A bucket with
     no good sample of connections, load, sessions or requests is uncovered (no score).)
   - (amended 2026-11-28 (plan 10), r2: jobs seconds per hour are scaled by the share of good jobs
     samples (`job_seconds × samples / good_jobs / hours`). A bucket with no good jobs sample, or
     with no counted request sample (`requests_samples == 0`), is uncovered.)
3. **Deploy window.**
   - The contiguous block of 5 buckets (wrapping midnight) whose buckets are all covered, with the
     lowest maximum score, then the lowest sum, then the earliest start hour from 00.
   - The proposed deploy window is the block's middle 4 hours: `[start+00:30, start+04:30]`. That
     leaves a 30-minute margin at each end.
4. **Reboot window.** The quietest of the block's buckets 1–3 (lowest score, then the earliest),
   as `[b:00, b+01:30]`. It always lies inside the deploy window.
5. **Refusals** (no proposal; the reason is printed and stored in `observe status`):
   - the period has not ended;
   - no block of 5 covered buckets exists ("not enough data: buckets H… have under 12 samples").
     - (amended 2026-11-28 (plan 10), r5: the refusal names each uncovered bucket with its reason
       ("03 under 12 samples", "04 no good conns sample", "05 no request counted").)
6. **Proposal.**
   - Path `hosts[<id>].windows`; value `{deploy: [[..]], reboot: [[..]], tz}`, with the tz kept
     from config; source `observe`.
   - Evidence: `base_version`, the 24 scores (null when uncovered), the sample counts, the period,
     and the chosen block.
   - A value equal to config is not proposed, and supersedes any open `observe` proposal at that
     path.
   - `approve` refuses a stale `observe` proposal exactly as it does an inventory one (0054 r7,
     exit 5).
   - (amended 2026-12-01, op: `observe propose` can also be run from the Observation page, per host or for all finished hosts, the actions `observe_propose` and `observe_propose_all` of 0076 r4.)

## Tests

- A fixed 48 h data set gives the exact windows.
- An uncovered quiet bucket is never chosen.
- Wrapping midnight works.
- A DST day buckets by local time.
- An equal value is not proposed.
- A stale proposal is refused.
