<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0062 Alert channels

Status: accepted (op 2026-11-28) · Area: G. Alerts and visibility

## Decision

`global.notify` lists the channels every alert goes to: ntfy, webhook or email. Secrets live in files.

## Rules

1. **Common fields.**
   - Each entry has a `name` (the config id shape, unique among channels) and a `kind`.
   - Unknown kinds and unknown fields are config `Failure`s.
2. **ntfy:**
   - `url`: `http(s)://host[:port][/path]`, with no query, fragment or userinfo;
   - `topic`: `^[A-Za-z0-9_-]{1,64}$`;
   - `auth` (bool, default false);
   - `tls_fingerprint` (optional, 0050 r2).

   It publishes JSON `{topic, title, message, priority, tags}` with a POST to `url`.
3. **webhook:**
   - `url`, with the same rules;
   - `auth`;
   - `tls_fingerprint`.

   It sends a POST of JSON `{key, event, title, body, since, at}` with `Content-Type: application/json`.
4. **email:**
   - `smtp_host`;
   - `port` (1–65535; default 587 for `starttls`, 465 for `tls`, 25 for `none`);
   - `tls`: `starttls` | `tls` | `none`, default `starttls`;
   - `user` (optional);
   - `from`;
   - `to` (1–10 addresses, each `^[^@\s]+@[^@\s]+$`).
5. **Secrets.**
   - `auth: true` (ntfy, webhook) or a `user` (email) needs `<secrets_dir>/notify-<name>.secret`, under the file rules of 0044 and 0050 r4.
   - It is sent as `Authorization: Bearer <secret>` (ntfy, webhook) or as the SMTP password.
   - It never appears in config, ledger, argv, logs, exceptions or output.
   - (amended 2026-12-05, launch review B8: the board's channel form (0069 amendment) stores the secret it is given as that same file: 0600, the exact bytes, written through a temp name and an atomic rename in the secrets dir, which must be the board's 0700 directory. It is never shown again, and it is never in the proposal, the ledger row (`notify_channel_set` records only whether it was written) or the log. Fix round 1 (ruling P27-3): a secret is accepted only for a name that is not live, or alone for a live channel whose settings do not change (a rotation, live at once, no proposal). A secret together with a change of a live channel is refused, because the new secret would reach the old receiver before approval. A name that is not live always needs its own secret: a file left by a removed or rejected channel stays (approval has no per-path hook) but is never reused.)
   - (amended 2026-12-05, p27 G5, G4 re-review N1/N2: the live-channel rules apply only to an EXACT name match; a name that differs from a live channel's only in case is refused, because it would read another file after approval. A change of a live channel that keeps its stored secret is proposed with a message that the secret stays in use for the new settings: when the receiver changes, enter its secret right after approval, or use a new name.)

6. **Transport.**
   - `https` verifies CA and host name against the system trust store. When `tls_fingerprint` is set, the 0050 r5 pin is used instead, before any request byte is sent.
   - `http` is a config `Failure` when `auth` is true.
   - SMTP `tls: none` is a `Failure` when `user` is set. `starttls` and `tls` verify CA and host name.
   - Redirects are never followed.
   - Timeouts are 10 s for HTTP and 20 s for SMTP.
   - A send is accepted on HTTP 2xx, or when SMTP accepts every recipient. Anything else fails with the status code or the exception type, never the response body.
   - (amended 2026-12-05, launch review r7) An email that SMTP took for some recipients and refused for others is not accepted, but it was delivered: it is recorded as sent to those who got it (0063 r2), never re-sent to them every pass.

## Tests

- Each kind's required fields, foreign fields and duplicate names are `Failure`s.
- `http` with `auth`, and `tls: none` with `user`, are `Failure`s.
- A redirect is not followed and fails.
- A sentinel secret never reaches the ledger, stdout or stderr on any failure.
