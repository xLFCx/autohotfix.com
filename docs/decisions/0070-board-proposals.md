<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0070 Board proposals

Status: accepted (op 2026-11-29) · Area: I. Onboarding

## Decision

The board shows every open config proposal and can approve or reject them, and can sign off a
host by adding its `approved` proposal. It uses the CLI's own rules and code, and it never
changes the config by any other path.

## Why

The spec's hard rule is that a proposal becomes config only when a person approves it. Until
now that person needed a shell. The board makes the same decision visible and clickable, while
the stale-version checks, the validated loader and the ledger stay exactly as they are.

## Rules

1. **The page.** `GET /proposals` lists every open proposal, oldest first:
   - id, source, host, path;
   - the value as one line of JSON, cut at 200 characters with "…" (the `proposals list` form);
   - the config version it was made against, or `-`;
   - its state: `ready`, or `stale: <what to do>` (the `approve` refusal text, 0054 r7).

   The page names the live config version. `/hosts/<id>` lists that host's open proposals in
   the same table, and Home shows how many are open, with a link.
2. **No address, no secret.**
   - Values and evidence pass the page text rules (0068 r7).
   - The address in a whole `hosts[<id>]` or `hypervisors[<id>]` proposal value (`addr`,
     `url`) is redacted as `<address of <id>>` on every page and message, even before that id
     is in the config.
   - A value key named like a secret (0044) is shown as `"<secret>"` at any depth.
   - (amended 2026-11-29 (plan 16): when the open proposals cannot be read, every page stays
     HTTP 503 "cannot tell" and the three proposal actions are "cannot tell"; the 0069 control
     actions still run, their message redacted with the config's addresses only and adding "
     (the open proposals could not be read)", so one bad row never blocks a kill switch.)
3. **The actions.**
   - `proposals_approve` (the chosen ids and the page's config version);
   - `proposals_reject` (the chosen ids);
   - `sign_off` (host).

   0069 r2 to r6 apply to each of them: one function in `actions.py`, `by` and `reason`
   required, the CSRF token and Origin check, and the outcome words and log line.
4. **Choosing proposals.** Each checkbox is a form field `p<id>`. One to 50 distinct ids are
   accepted. Anything else is HTTP 400 naming `ids`, and nothing is written. The config version
   is the field `base_version`.
5. **Approve.**
   - It calls the same `approve` as the CLI.
   - A config that has moved past `base_version` is refused with "config is at version \<M>;
     review the proposals again". A stale proposal and a person proposal that breaks 0060 are
     refused with the CLI's own text. In every refusal, nothing is written and the proposals
     stay open.
   - When the file was written but the database commit failed (the CLI's exit 4), the outcome
     is "cannot tell: the new config version may exist; reload the proposals page before
     retrying".
   - The `config_approved` row gets `"via": "board"` and `"reason"`.
   - (amended 2026-11-29 (plan 16): the CLI's `proposals approve` also exits 4 with the "may
     exist" text when a state database error escapes approve (a failed COMMIT after the link);
     it never ends in a traceback.)
6. **Reject.**
   - It decides the proposals as `rejected`, with `by`.
   - Both paths now write one `proposals_rejected` row, `{"ids": [...]}`. The board adds
     `via` and `reason`.
   - Rejecting an imported host's `hosts[<id>]` proposal says that its key stays installed
     on the host, and points to the README steps.
7. **Sign-off.**
   - `sign_off` adds the `person` proposal `hosts[<id>].approved = true` through the code of
     `proposals add` (0060).
   - Its evidence is `{base_version, reason, by, via: "board"}`.
   - It never approves. The form shows only for a configured host whose `approved` is false
     and that has no open proposal on that path.
   - (amended 2026-11-29 (plan 16): before any write, sign-off refuses "host \<id> is already
     approved" and "an approval proposal for \<id> is already open". This is stricter than
     `proposals add`, which supersedes an open proposal on the same path: a deliberate
     departure from 0069 r2's "same refusals".)
8. **Nothing else.** The board does not add any other `person` path, edit a value, or roll the
   config back. Those stay CLI-only in v1.

## Tests

- Approve and reject through the board write the CLI's version file and rows, plus `via`.
- An approve from a page rendered at version N, after the config moved on, writes nothing.
- A stale proposal is shown as stale and its approve is refused, staying open.
- An imported host's address is on no page and in no message.
- A bad id set (none, more than 50, a duplicate, not an integer, unknown) writes nothing.
- Sign-off then approve makes the host approved; sign-off alone changes no config.
