<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0073 Board import

Status: accepted (op 2026-11-30) · Area: I. Onboarding

## Decision

The person can import discovered hosts from the board's `/setup` page, including the very first
import on a fresh appliance. The board does what `autohotfix import` does (0053), with the same
rules and the same writes. One submit imports 1 to 4 hosts with one shared login.

## Why

Onboarding still needed a shell for its one mandatory step. Slice 1 (0072) shows what discovery
found but stops at "run this command". The op chose to import from the page, and to include the
first import (the one that writes config v1).

## Rules

1. **Enabling.** `board serve` takes `--keys-dir`, `--known-hosts` and `--import-without-tls`.
   The import form and `POST /act/import` exist only when all three are given. Otherwise `/setup`
   is byte-identical to slice 1 and `POST /act/import` is 404.
   - (amended 2026-12-01, op: the same three flags also enable the hypervisor connection form and the actions `hv_cert` and `hv_add` of 0074.)
   - (amended 2026-12-02, op: on a front request (0077 r3) `--keys-dir --known-hosts` are enough; `--import-without-tls` still controls the tunnel (0077 r5).)
2. **Transport.**
   - Only the SSH-tunnel path works today: the board binds loopback only (0067 r7), and Host and
     Origin checks accept only loopback names over http.
   - The flag `--import-without-tls` is the gate. It is for use only when the path to the board is
     already encrypted (an SSH tunnel to the loopback port).
   - There is no `X-Forwarded-Proto` code. A TLS front, with the Host and Origin changes it
     needs, is deferred to the Alpine-image plan.
   - (amended 2026-12-02, op: the loopback-only path and the deferred TLS front above are superseded by 0077 (TLS front through nginx); the tunnel path is unchanged.)
3. **The form.**
   - It sits in the Discover section, in the unmasked view only.
   - Per discovered SSH host not already in config: a checkbox `host=<addr>`, and one radio
     `fp-<addr>` per recorded fingerprint (type and SHA256). None is preselected.
   - Shared fields: user, password (type=password, autocomplete=off) or private key (textarea),
     time zone (select, preselected to the appliance's own zone, else UTC), by and reason.
   - With no config version, a required checkbox `approve_v1`: "I approve the first
     configuration (v1) with the hosts that import successfully".
   - The masked view (`?mask=1`) shows no form: "unmask to import".
4. **Validation before any connection.** Nothing is read from the network first. A bad field is
   HTTP 400 that names the field and never its value.
   - 1 to 4 hosts. Each is an IPv4 address, is in `discovered` and is not in config.
   - Exactly one picked fingerprint per host, shaped `SHA256:<43>`.
   - The user matches the import's user pattern.
   - Exactly one of password or key, non-empty.
   - The time zone is a real zone. `by` and `reason` follow 0069 r3.
   - `approve_v1` is `yes` when no config version exists.
   - The body limit is `IMPORT_MAX_BODY`, 32768 bytes; above it is HTTP 413. The CSRF and Origin
     checks run as for every POST (0067 r5).
5. **Credentials.**
   - `/act/import` is routed before the shared form parser. Its own reader puts the body in a
     `bytearray` and decodes `password` and `key` straight into bytearrays. Other fields are
     parsed to text, multi-valued (the repeated `host=` checkboxes need it). The body and key bytearrays are wiped in a `finally`.
   - The password becomes the importer's `Password`. Copies that WSGI itself hands over are the
     0053 limit, as for the CLI.
   - A pasted key is written to a fresh 0700 temp dir (`autohotfix-board-key-*`) as a 0600 file.
     `ssh-keygen -y -P '' -f <file>` checks it. A non-zero exit refuses: "the key has a
     passphrase or is not a private key; use the CLI". The key is used as the login key, then
     overwritten with zeros and removed with its dir in a `finally`.
   - `board serve` removes leftover `autohotfix-board-key-*` dirs from the temp dir at start.
   - A failed submit never refills the password or key field. No secret reaches a log, page,
     ledger row, exception text, argv, environment, header, message or a file left on disk.
6. **One import at a time.** A board-wide import lock is taken without blocking. A second submit
   gets 303 and "an import is already running", and nothing is read. The import does not hold the
   action lock throughout, so pause and kill stay usable.
   - (amended 2026-12-01, op: this lock is shared with `hv_add` (0074 r8). A busy lock gives "an import or connection check is already running" in both cases.)
   - (amended 2026-12-01, op: the lock also covers `discover` and `inventory` (0076 r6). A busy lock gives "another setup job is already running (import, connection check, discover or inventory)" in every case.)
7. **Time bound.**
   - At most 4 hosts per submit, and a 10-minute deadline checked before each host.
   - Hosts not started are reported "not started: the 10-minute limit was reached; submit them
     again".
   - When the import ends, the session is refreshed before the message is stored (0067 r4).
8. **Shared core.** The per-host loop sits behind one function that the CLI and the board both
   call. It returns structured per-host outcomes and takes a `stop` event. The CLI prints what it
   printed before: the same bytes, exit codes and Ctrl-C path. With no config version, the
   verified hosts are written together as v1 at the end, with `approved_by` set to the form's
   `by`, as the CLI does. Otherwise each host gets one `hosts[<id>]` proposal.
9. **By, reason, via.** Board rows only: `host_imported` and `host_import_failed` gain `by`,
   `reason` and `via: "board"`. Proposal evidence gains `reason` and `via` (it already has `by`).
   CLI payloads are unchanged.
10. **Shutdown.** `board serve` handles SIGTERM like Ctrl-C. It sets the import `stop` event and
    waits up to 120 seconds for the import thread.
    - The host in progress finishes or fails on its own timeouts. No new host starts.
    - In a no-config batch, hosts verified but not yet written get `host_import_failed` with
      removal steps, as on the CLI's Ctrl-C. Unstarted hosts are left alone.
   - (amended 2026-12-01, op: shutdown also stops a running discover or inventory the same way, at the checks of 0076 r6, and waits up to 120 seconds for the lock.)
11. **No config version.** A missing config version is not "cannot tell" (0068 r6).
    - `/setup` renders without a config: Discover and Import as usual, Hypervisors "none
      configured", no Next steps, no Names. Redaction is the paths-only redactor plus `/setup`'s
      own rules.
    - `/about` renders as usual.
    - Every other page is 200 with a fixed "Not set up yet: start at Setup" body.
    - Every action but `import` is 303 with "not set up yet: import a host first", and writes
      nothing.
    - Any other config load failure stays HTTP 503 "cannot tell".
   - (amended 2026-12-01, op: `discover` is admitted with no config version, so every action but `import` and `discover` is refused then; `inventory` and the observe actions are refused with "not set up yet: import a host first" (0076 r2).)
12. **Message has no address.** The one-shot message is
    `import: <a> imported (<ids>), <r> refused, <d> did not run, <f> failed, <n> not started;
    details in the Import table on Setup`, plus `; configuration v1 approved by <by>` for v1.
    Ids are safe on every page. The per-host detail is the Import table, under `/setup`'s address
    rules (0072 r3). The message still passes the free-text redaction (0069 r5).
    - Note (2026-11-30, plan 20 Task 6): two tails go beyond the fixed template. When the
      10-minute deadline left hosts not started, `; not started: the 10-minute limit was reached;
      submit them again` is appended (a stop on shutdown keeps the plain count). When the pasted
      key is refused by its check, no host was contacted and no row is written, so the key's fixed
      refusal text ("the key has a passphrase or is not a private key; use the CLI", or "the key
      check (ssh-keygen -y) did not run") replaces "details in the Import table on Setup".
13. **Log line.** `board: import <n> hosts: <a> imported, <r> refused, <d> did not run, <f> failed,
    <x> not started`. It carries no address, who, why or secret.

(amended 2026-12-05, launch review B3 / r6: `POST /act/rekey` re-keys one configured host (0053 amendment). It goes through the same router path as `/act/import`: the serve flags or 404, the setup lock without blocking, the import's body reader (secrets in bytearrays), and CSRF. Its fields: `host` (an import id in the live config, else 400), `confirm=yes` (else 400: the explicit confirmation step), an optional `fp` used only when no host key is pinned, exactly one credential, and who/why. The login is the host's configured `ssh_user`. The outcome is one redacted message on Setup and one log line naming the outcome only.)

## Tests

- A sentinel password and a sentinel key body appear nowhere: not in any fake runner call's argv
  or env, ledger rows, stderr, response bodies or headers, the stored message or exception text.
  The temp key dir is gone after success, refusal and an exception.
- Without the three serve flags, `/setup` is byte-identical to slice 1 and `POST /act/import` is
  404.
- Each 400 case names its field and makes no runner call. 5 hosts is 400. A 33 KB body is 413.
- The masked page has no form and no address in its HTML source.
- CLI-equivalent scenarios through the board give the same config writes and ledger rows, plus
  by, reason and via.
- Fresh appliance: `/setup` is 200 with the form and `approve_v1`; other pages say "Not set up
  yet"; other actions are refused; import without `approve_v1` is 400; with it, v1 holds exactly
  the verified hosts and `approved_by` is the form's `by`.
- A second concurrent submit gets "already running". A pause action during an import still works.
- Deadline: a fake clock past 10 minutes leaves later hosts "not started" with no runner call for
  them.
- Stop event set mid-batch with no config: verified hosts get removal-step rows and no v1 is
  written.
- The CLI import tests are unchanged and green.
