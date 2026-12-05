<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0063 Alert delivery

Status: accepted (op 2026-11-28) · Area: G. Alerts and visibility

## Decision

`autohotfix notify send` sends what is due on every channel, records only what a channel accepted, and keeps alerting at most once per 23 h while an alert stays open.

## Rules

1. **Due.** Per channel and key, where "last event" is the newest `notify_sent` row for that channel and key:
   - an open alert whose last event is not `alert`, or whose last alert is at least 23 h old, gets an `alert`;
   - a key that is no longer open, whose last event is `alert`, gets a `recovered`, titled `<title>: RECOVERED`.

   A repeat keeps the title, so a receiver can group it.
2. **Record after acceptance.**
   - An accepted send appends `notify_sent` `{key, channel, event, title}`.
   - A failed send appends `notify_failed` `{key, channel, event, why}` and is due again on the next pass.
   - The 23 h window counts from the last ACCEPTED alert.
   - (amended 2026-12-05, launch review r7) A partial email delivery (some recipients refused, the rest accepted) appends `notify_sent` with `why`, `delivered_to` and `refused`, so the window moves and the recipients who got it are not sent the alert again every 15 minutes. The pass lists it under `failed` with the refused addresses (exit 1), and `notify status` shows `refused` on that send. The 23 h repeat goes to every recipient again. When the refused recipients cannot each be matched to exactly one configured address (an address that parses as two recipients, two entries naming the same one), it is a plain failed send instead (G1 fix round 1: fail closed).
3. **Cap.**
   - At most 20 sends per channel per pass: alerts first (oldest `since` first), then recovered.
   - The rest are `deferred` in the output, never dropped.
4. **One pass at a time.** A `notify` lock beside the host locks (0032). A busy lock means did_not_run.
5. **Exit codes.** 0 when every due send was accepted or nothing was due; 1 when any send failed; 2 for did_not_run (state pairing 0059, config, lock). Stdout carries one JSON object `{outcome, reason, sent, failed, deferred}`.
6. **Channel identity is the name.**
   - A removed channel gets nothing more.
   - A renamed channel is a new channel: open alerts are sent on it.
   - With no channels configured, the outcome is `passed` and the reason "no channels configured: nothing alerts".
7. **`notify test --channel N`** sends one test message and appends `notify_test` `{channel, accepted, why}`. Exit 0 when accepted, 1 when not.
8. **`notify status`** is read-only. It shows the open alerts with `since`, and per channel the last accepted send per key. Exit 0.
9. **Schedule.** `notify send` runs every 15 minutes on its own schedule, separate from `run`. An alert that opens and clears between two passes sends nothing.

## Tests

- First alert, no repeat inside 23 h, a repeat at 23 h, and RECOVERED after it clears.
- No RECOVERED without an earlier alert on that channel.
- A failed send is retried next pass, and its 23 h window counts from the accepted send.
- A partly refused email is not re-sent to the recipients who got it until the 23 h repeat.
- The cap defers the rest to the next pass.
- A busy lock is did_not_run.
