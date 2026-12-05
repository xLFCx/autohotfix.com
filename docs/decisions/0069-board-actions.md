<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0069 Board actions

Status: accepted (op 2026-11-28) · Area: H. Self-protection

## Decision

the board can run seven control actions with the CLI's own rules. Each one records who and why, refuses what the CLI refuses, writes the row the CLI writes, and writes nothing when it cannot read what it must check.

## Rules

1. **The actions.**
   - (amended 2026-12-01, op: the action `safety_net` is defined in 0075 r4.)
   - (amended 2026-12-01, op: five more actions are defined in 0076 r2–r4: `discover`, `inventory`, `observe_start`, `observe_propose` and `observe_propose_all`; the first two exist only with the serve flags of 0073 r1. `discover` and `inventory` are routed before the shared form parser, as `import` is.)
   - `pause_set` (host, for 1 h, 4 h, 24 h or 7 d);
   - `pause_release` (host);
   - `hold_release` (host);
   - `needs_human_ack` (host, tag);
   - `kill_set`;
   - `kill_clear`;
   - `breaker_resume`.

   Nothing else is a board action.
   - (amended 2026-11-30, op: one more action, `import`, is defined in 0073. It has its own body limit, `IMPORT_MAX_BODY` of 32768 bytes, and is routed before the shared form parser.)
   - (amended 2026-12-01, op: two more actions, `hv_cert` and `hv_add`, are defined in 0074. Both are routed before the shared form parser. `hv_add` has its own body limit, `HV_MAX_BODY` of 4096 bytes.)
   - (amended 2026-11-29 (plan 15): three more actions, `proposals_approve`, `proposals_reject` and `sign_off`, are defined in 0070.)
2. **One implementation.** Each action is one function in `autohotfix/actions.py`, called by both the CLI and the board. Both give the same refusals, the same row kind and the same payload. The board adds `"via": "board"`.
3. **Who and why.** `by` and `reason` are required form fields under the 0011 rules: one non-empty printable line of at most 200 characters. A missing or bad value is HTTP 400, names the field without echoing its value, and writes nothing.
4. **The request.**
   - It is `POST /act/<name>` with the 0067 r5 CSRF token and Origin check, a logged-in session, and the action's fields.
   - `host` is checked against `HOST_ID_RE` and the config's hosts; `tag` against `TAG_RE`.
   - An unknown action or a bad field is HTTP 400. A forged request is 403, as in 0067.
   - A request that is accepted answers 303 to its `back` page (`/`, `/hosts` or `/hosts/<id>`, else `/`) with a one-shot message.
   - (amended 2026-11-29 (plan 16): `back` may also be `/proposals` (0070).)
   - (amended 2026-12-01, op: one more action, `safety_net`, is defined in 0075, and `back` may also be `/setup`.)
   - (amended 2026-12-01, op: `back` may also be `/observation` (0076 r4).)
5. **Outcomes.**
   - `done: <what changed>`.
   - `refused: <the CLI's refusal text>`.
   - `cannot tell: <reason>`: the writable state check (0059), the config or a control row could not be read, and nothing was written.

   The message passes through the page text rules (0068 r7).
   - (amended 2026-11-29 (plan 14): "cannot tell" means nothing was written, unless the message adds "the action may have been recorded; reload the page to see": a failure after the write (the ledger grew, or could not be re-read) is never reported as nothing written (0021).)
   - (amended 2026-11-29 (plan 15): when the state database fails to close after the action, "done" and "refused" stay as they are and the message adds " (the state database did not close cleanly)".)
6. **Log.** Each action logs one line, `board: action <name> <done|refused|cannot tell|bad request>`. There is no who, why, address or token in it.

(amended 2026-12-05, launch review B3 / r6: one more action, `forget_host_key`, field `addr` (an IP literal in canonical form, else 400). It has the same gate as every action (Origin, session, CSRF, who/why, the config and writable state, `_LOCK`). It needs the serve flags of 0073 r1 (else refused, nothing written). It removes that address's known_hosts lines (0053 amendment) and writes `host_key_forgotten` {addr, removed, by, reason, via}. No line for the address: refused, nothing written.)

(amended 2026-12-05, launch review B8: more board actions, for a machine with no CLI. Each has the gate every action has (Origin, session, CSRF, who/why, the config and writable state, the writer lock); a bad field is 400 naming it. `unit_set` (`host`, `unit`, `how`, `how_arg`, `check_cmd`, `health_url`, `health_expect`, `health_clear`), `reboot_policy` (`host`, `reboot`, `reboot_window`), `watch_set` (`host`, `watch`) and `notify_remove` (`channel`) each add `person` proposals through `person_propose` (0060). No field starts with `p`. A submit with nothing to change, a unit not in the config, or a path with an open proposal is refused; the values of one submit load together or nothing is written. They write no ledger row: the proposal is the record. `notify_test` (`channel`) is `notify test` (0063 r7). Three more go through the import's router path (the serve flags or 404, the setup lock, the secret-form reader, CSRF): `notify_set` (0062 amendment) and `reboot_now` and `revert`, which run the CLI command's own function in the background (0049, 0027 amendments). A board process that exits stops a running reboot or revert as a killed CLI would: its host lock is freed with the process, and a revert's hold, written first, stays. Fix round 1 (ruling P27-3): `notify_test` sends outside the writer lock, and `how_arg` is refused for a pickup other than drain or graceful.)

## Tests

- Each action writes the same row kind and payload as its CLI command, plus `via`.
- Each CLI refusal is refused the same way through the board.
- An action whose check cannot read writes nothing.
- A POST without its token, or with a foreign Origin, writes nothing.
- A missing `by` or `reason` writes nothing.
- A reload after an action does not repeat it.
- The log line carries no who or why.
