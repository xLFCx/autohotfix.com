<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0067 Board access

Status: accepted (op 2026-11-28) · Area: H. Self-protection

## Decision

every board page needs a logged-in admin session. A session ends after 30 minutes idle or 12 hours in all, and every state-changing request carries a CSRF token.

## Rules

1. **The password.**
   - It is set only by `autohotfix board passwd`, which reads it from the terminal twice, or once from stdin with `--stdin`. It is never taken from argv.
   - It must be at least 12 characters.
   - It is stored as `scrypt$16384$8$1$<salt b64>$<hash b64>` (16-byte salt, 32-byte hash) in `<secrets_dir>/board-admin.scrypt`, under the 0044 file rules (0600, owned by the service user).
   - No default password ships. Until the file exists, the board answers every path with the "set a password" page (HTTP 503).
   - (amended 2026-12-04, op, 0078 r1: on a front request, while no password exists, every page is the claim page (claim code plus a new password twice); a successful claim writes the password, logs the person in and lands on Setup; on the loopback tunnel it is the set-password page, reworded to point at the console. No default password ships.)
   - (amended 2026-11-29 (plan 14): /static/board.css, public static content, is served even when no password file exists, so the set-password page is styled; every other path still gets the set-password page.)
2. **Login.**
   - `POST /login` with `password` and the login token.
   - It is checked with `hmac.compare_digest` against a fresh scrypt of the input.
   - Success sets the `ahf_session` cookie (`HttpOnly; Secure; SameSite=Strict; Path=/`) to a new 32-byte random token, then redirects to `/`.
   - Failure re-shows the form with "wrong password" and no other detail.
3. **Throttle.**
   - After 5 failures within 15 minutes, every login attempt is refused for 60 seconds with HTTP 429, password right or wrong.
   - A success clears the count.
   - No client address is stored.
   - (amended 2026-12-02, op: with the TLS front there are two windows, `front` and `tunnel`, each with these numbers; a login counts in its own listener's window only (0077 r6).)
   - (amended 2026-12-05, op ruling R1, launch review r1 / r9 I2: on the front and the claim the window and the lock are kept per client address, as nginx forwards it (0077 r2 r6): the full address, IPv4 or IPv6 (not the IPv6 /64: every SLAAC host on a LAN shares one; fix round 1, ruling P27-1). A device that keeps failing locks only itself; the right password from any other address is never refused by it. The tunnel keeps its one window. The address is kept in memory only as a keyed digest (a per-process random key), never in clear and never logged; "no client address is stored" now means that.)
4. **Sessions.**
   - A session is kept in memory only.
   - It ends 30 minutes after its last request, 12 hours after login, at `POST /logout`, or when the board restarts.
   - An ended or unknown session gets a redirect to `/login`.
   - (amended 2026-12-04, op, 0078 r2: every session made before the password was written, changed or removed ends, and a session lasts only as long as the password it was made under.)
   - (amended 2026-11-30, op: when an import ends, the session is refreshed, so a long import does not log the person out (0073 r7).)
5. **CSRF.**
   - Every POST needs a token equal to its session's token: the pre-login token for `/login`, set as cookie `ahf_login`.
   - When an `Origin` header is present, it must equal the request's own origin.
   - Anything else is HTTP 403 and changes nothing.
   - (amended 2026-12-02, op: on a front request the Origin must equal `https://` plus the Host as sent (0077 r4).)
   - (amended 2026-12-05, launch review r1: the pre-login token is stateless, `<nonce>.<expiry>.<HMAC>` under a per-process key, valid for 1 hour and once. It was a pool of 1000 that 1000 unauthenticated `GET /login` emptied. It is the `ahf_login` cookie (flags unchanged) and the form field, so it works only from the browser holding the cookie. One use is kept by a bounded set of spent tokens: a token is spent only by a POST that passed the lock check and holds a scrypt slot, just before the scrypt check (login) or just before the claim lock (claim, amended 2026-12-05, p27 G5: inside that lock the claim may still be refused, for an appliance already claimed, a code a reset replaced or a client locked meanwhile, and the token stays spent; a claim whose two passwords differ or are too short spends nothing); evicting an entry re-enables only that token, for the browser that spent it. The expiry must be written canonically (no leading zero). An expired token of this process, sent with its own cookie, brings the form back with a fresh token and "This page expired; enter it again." instead of a 403; a forged or foreign token stays a 403. The claim page's token is the same token.)
6. **Headers on every response.**
   - `Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: same-origin`
   - `Cache-Control: no-store`
   - (amended 2026-12-04, op: was `no-referrer`. Under `no-referrer` a browser sends `Origin: null` on the board's
     own form POSTs (Fetch: the request's origin is serialized as `null` for that policy), and r5 refuses `null`, so no
     browser could log in. `same-origin` still sends no referrer to any other site. r5 keeps refusing `null`.)
7. **Bind.** `board serve` listens on `127.0.0.1` or `::1` only. Any other address is refused before binding.
   - (amended 2026-12-02, op: the board also serves a unix socket for the TLS front, `--front-socket` (0077 r3); it never listens on a network address.)
8. **Logs.** A failed login logs one line, `board: login failed (n in window)`, with no password, address or session token. No secret ever appears in a page, a log or an error.

## Tests

- No password file gives the set-password page on every path.
- A wrong password is refused, and the sixth attempt inside 15 minutes is a 429 even with the right password.
- An idle session expires at 30 minutes, and any session at 12 hours.
- A POST without the token, or with a foreign `Origin`, is a 403.
- Every response carries the headers.
- A non-loopback bind is refused.
- A sentinel password appears in no output.
