<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0077 LAN access through a TLS front

Status: accepted (op 2026-12-02) · Area: H. Self-protection

## Decision

A person on the LAN reaches the board over HTTPS through nginx. nginx terminates TLS with a
self-signed certificate whose SHA-256 fingerprint the appliance shows, and talks to the board over
a unix socket. The loopback port and its tunnel rules stay exactly as they are.

## Why

The board is reachable today only through an SSH tunnel (0067 r7, 0073 r2). The appliance design
promises `https://<appliance>/` with a fingerprint the person can compare. Op choices 2026-12-02:
plan 24 is appliance slice 1; approach A (nginx terminates TLS); the front reaches the board over a
unix socket only nginx and the board can open; front and tunnel logins get separate failure
counters. The Alpine image, openrc units, first boot, console text and re-issuing the certificate
when the address changes are the next slice.

## Rules

1. **The certificate.** `autohotfix board tls-init --secrets-dir D [--name N]… [--ip A]…
   [--days 3650] [--replace]` and `board tls-show --secrets-dir D`.
   - Files: `<secrets-dir>/board-tls.key` mode 0600 and `<secrets-dir>/board-tls.crt` mode 0644.
     `tls-init` refuses (exit 2, `already exists: use --replace`) when either exists. `--replace`
     writes and verifies the new pair first, and only then renames the old pair to
     `board-tls.key.bak.<YYYYMMDDTHHMMSSZ>` and `board-tls.crt.bak.<YYYYMMDDTHHMMSSZ>`, mode 0600
     (a failure before that point leaves the old pair untouched).
   - Names: `--name` given, else the hostname (and `<hostname>.local` when it has no dot).
     Addresses: `--ip` given, else every global IPv4 of the machine (`ip -j -4 addr`, read as
     discover's `own_subnets` reads it).
   - It runs `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days <N>
     -subj /CN=<first name> -addext subjectAltName=<DNS:…,IP:…> -keyout <tmp key> -out <tmp crt>`
     through `autohotfix.localrun`, with temp files in D, then fsync and rename into place. No key
     byte appears in argv, the environment, stdout, stderr, a log or a page. A missing or failing
     `openssl` is exit 2 with one fixed line; its stderr is not echoed.
   - (amended 2026-12-05, p27 G5, launch review r1 minors) A first name longer than 64 characters
     (the X.509 CN limit) gets the fixed CN `autohotfix`; the SAN still carries every name. With
     `--replace`, a rename failure after the old pair moved to `.bak` renames the backups back
     before the error, so the old pair stays live and no half pair is left.
   - It prints `fingerprint SHA256:<32 upper-case hex pairs joined by ":">` (SHA-256 of the
     certificate DER) and the names and addresses covered.
   - `tls-show` reads the fingerprint, the SANs and the expiry from `board-tls.crt` with the
     standard library only. A missing or unreadable file, or a certificate Python cannot decode,
     is exit 2 with a fixed reason; `board serve --front-socket` refuses for the same reason.
2. **The nginx config.** `autohotfix board nginx-conf --secrets-dir D --socket PATH
   [--https-port 443] [--http-port 80] [--out FILE]` prints one config, or writes it atomically
   with mode 0644.
   - Port 80 (IPv4 and IPv6) only answers `return 301 https://$host$request_uri;` (to the HTTPS
     port when it is not 443). Plain HTTP never reaches a board page.
   - One HTTPS server, `default_server` on the HTTPS port (IPv4 and IPv6), `server_name _`,
     presenting the same certificate for every request. Browsers send no SNI for
     `https://<IP>/`, so the default server must carry the real certificate; the board, not nginx,
     refuses an unknown name (r4).
   - TLS 1.2 and later, `client_max_body_size 64k`, `client_body_timeout 30s`,
     `proxy_read_timeout 900s`, `proxy_send_timeout 900s`, `proxy_buffering off`.
   - `proxy_pass http://unix:<PATH>:`; `proxy_set_header Host $http_host` (keeps the port, so
     Origin matches on a non-443 port); `proxy_set_header X-Forwarded-For ""` (the board stores no
     client address). No HSTS: a self-signed certificate plus HSTS can lock a browser out after a
     rotation.
   - (amended 2026-12-05, op ruling R1, launch review r1 / r9 I2) Every location that proxies also
     sets `proxy_set_header X-Real-IP $remote_addr` (it replaces any value the client sent), and
     the server drops headers with `_` (`underscores_in_headers off`, `ignore_invalid_headers on`).
     `location = /login` and `location = /claim` add `limit_req zone=autohotfix_auth burst=5
     nodelay` and `limit_req_status 429`; before the servers, in the http context, a `map` gives
     POST the key `$binary_remote_addr` (any other method the empty key, which is not counted) and
     `limit_req_zone ... zone=autohotfix_auth:1m rate=10r/m`.
3. **The front socket and the marker.** `board serve --front-socket PATH` serves the same app on a
   unix socket for nginx, next to the loopback port (0067 r7).
   - It needs `board-tls.crt` in `--secrets-dir`. It reads the certificate's SAN DNS names and IP
     addresses as the one source of truth, with no separate name list. A missing or unreadable
     certificate, or one with no SAN, is exit 2 before binding.
   - The socket is mode 0660, owned by the board's user and the group of PATH's directory. The
     directory must exist and must not be world-writable. A stale socket at PATH is removed; any
     other file there is refused, exit 2 before binding. The socket file is removed when
     `board serve` exits (best effort) and swept at the next start.
   - ⛔ A request is a front request if and only if the board's own unix-socket handler set
     `environ["autohotfix.front"] = True`. The loopback handler removes that key if present. No
     header, query or body can set it, and `X-Forwarded-*` is never read anywhere. Trust follows
     who can open a file, not a header any local process can forge.
   - On a front request the scheme is `https`.
   - (amended 2026-12-04, op, 0078 r3: the board re-reads the certificate's names when the file
     changes, so a re-issued certificate takes effect without a restart and sessions survive. The
     names still come only from the certificate, never from a header.)
4. **Host and Origin on the front.** Only front requests change; the tunnel is byte-identical to
   today.
   - `_host_ok` accepts a certificate DNS name or address, with an optional `:port`, IPv6 in
     brackets. DNS names compare case-insensitively with any port; IPv6 compares as an address
     (`[2001:DB8::5]:443` matches certificate address `2001:db8::5`); a bare unbracketed IPv6 is
     421. Anything else, and a missing Host, is HTTP 421, never a 500.
   - Certificate names are plain ASCII DNS labels (`tls-init` makes no other), and a Host is
     read only as ASCII letters, digits, `-` and `.`, so a wildcard or non-ASCII name can never
     match a Host.
   - `_origin_ok` requires an Origin present to equal `https://` plus the Host exactly as sent.
5. **Credential forms per listener.** `ctx.importer` is set when `--keys-dir --known-hosts` are
   given and either `--import-without-tls` or `--front-socket` is given.
   - A credential form or POST (import, `hv_cert`, `hv_add`, `discover`, `inventory`) is offered
     and accepted on a front request. On a tunnel request only when `--import-without-tls` was
     given; otherwise the existing 404 and page bytes. Enabling the front never opens the tunnel
     path by itself.
6. **Separate login counters.** `auth.Sessions` keeps two failure windows, `front` and `tunnel`,
   each with the 0067 r3 numbers (5 failures within 15 minutes, then 60 seconds).
   - A login is counted and throttled in its own listener's window only; a success clears only its
     own. No client address is stored. The 429 text is unchanged.
   - A LAN device guessing passwords therefore cannot lock the SSH-tunnel login, which is the
     recovery path.
   - (amended 2026-12-05, op ruling R1, launch review r1 / r9 I2) The appliance (0078) has no
     tunnel, so the front is the only way in and the tunnel is no recovery path there. The front's
     window (and 0078's `claim` window) is therefore kept PER CLIENT: the board reads the address
     from `X-Real-IP` (r2) on a front request only (r3's marker; a tunnel request never reads it),
     the full address, IPv4 or IPv6 (/128; IPv4-mapped is IPv4; a zone id is garbled), a
     missing or garbled header one shared `unknown` bucket. (Not the IPv6 /64, fix round 1,
     ruling P27-1: every SLAAC host on a LAN shares one /64, so a neighbour could lock the admin
     out. A host churning privacy addresses is a many-address attacker, bounded below.) A
     device that keeps failing locks only itself; the admin from another address logs in. At most
     4096 client buckets per channel: when full, idle ones go first, then the oldest one not
     locked (a lock is never evicted); if all are locked, a new address counts in an `overflow`
     window that never locks, because locking it would refuse everyone. Only the two scrypt slots
     bound guessing there (nginx's `limit_req` keys each full address, so it does not bound
     address churn), and that margin depends on how fast the machine runs scrypt. The tunnel
     keeps one window, unchanged. The addresses are kept only as a keyed digest in memory and
     never logged.
7. **Logs.** The front writes counts only, never a name, address, Host or certificate detail.
   - One start line carries the number of certificate names and addresses.
   - A failed login on the front logs `board: login failed on the front (<n> in window)`; one on
     the tunnel logs the unchanged 0067 r8 line, `board: login failed (<n> in window)`.

## Alternatives

- **B. The board terminates TLS itself and binds the LAN address.** Drops 0067 r7 and exposes the
  threaded standard-library server. Rejected.
- **C. stunnel or socat instead of nginx.** Not what the appliance design names; fewer controls.
  Rejected.
- **Front trust by loopback client.** Trusting every loopback client lets any local process claim
  to be the front. Rejected by the op in favour of the unix socket.
- **Front trust by a shared-secret header in the nginx config.** A header any local process can
  forge. Rejected by the op.
- **Lockout by client address through a forwarded address.** Needs client IPs, against 0067 r3.
  Rejected by the op. (Adopted 2026-12-05, op ruling R1: on the appliance the front is the only
  way in, and one global front window let one LAN device lock the owner out (launch review r1 /
  r9 I2). r6 as amended; 0067 r3 amended to keep the address only as a keyed digest.)
- **A single global lockout.** A LAN guesser could lock the admin out of the tunnel. Rejected by
  the op in favour of separate counters.

## Tests

- tls-init: refuses an existing pair; `--replace` keeps a 0600 `.bak`; key 0600, crt 0644; names
  and addresses given or defaulted; the printed fingerprint equals the SHA-256 of the written DER;
  a missing or failing `openssl` is exit 2 with fixed text; no key bytes on stdout or stderr and
  none in argv.
- tls-show: fingerprint, SANs and expiry from a real file; missing or garbled is exit 2.
- nginx-conf: golden output for a fixed certificate; non-443 redirect target; `--out` atomic 0644.
- serve: without `--front-socket` the board is byte-identical to main and
  `X-Forwarded-Proto: https` with a LAN Host on loopback is still 421; with it, a request on the
  socket logs in and passes CSRF and Origin, a foreign Origin is 403, an unlisted or missing Host
  is 421; the same forged headers on the loopback port change nothing; a bad socket path, a
  world-writable directory or a missing certificate is exit 2 before binding; a stale socket is
  replaced and a regular file refused; socket mode 0660.
- Credential forms: front with keys-dir and known-hosts but without `--import-without-tls` offers
  them on front requests and 404s on tunnel requests; with both flags, both.
- Throttle: 5 failures on the front make the front's 6th a 429 while a tunnel login with the right
  password succeeds, and the reverse; no client address stored.
- Per-client throttle (2026-12-05): an attacker failing once a minute for 2 h never refuses the
  admin at another address (login and claim), also from the same IPv6 /64; the tunnel ignores
  the header; IPv6 keyed per full address;
  a missing or garbled header is one bucket; a lock survives address churn past the cap; the
  rendered config sets `X-Real-IP` in every proxying location and `limit_req` on `/login` and
  `/claim`; 1000+ token mints never invalidate an earlier token.
- Lab (opt-in): nginx on unprivileged ports in front of the board, a login and one action over
  HTTPS pinned to the printed fingerprint, by name and by IP.
