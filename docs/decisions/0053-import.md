<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0053 Import

Status: accepted (op 2026-11-27) · Area: I. Onboarding

## Decision

The import uses the person's credential once to install the appliance's own key for that host,
proves the key works, and forgets the credential.

## Why

The appliance should hold only keys it made, one per host, restricted to its own address. The
person's password or key is needed for one session and must leave no trace. A host key that was
only seen once is confirmed by the person, never trusted on first use.

## Rules

1. **Credential.** A password read with no echo (or `--password-stdin`), or `--login-key <file>`
   (the person's own key, read in place, never copied).
   - A password reaches `ssh` only through a FIFO in a private 0700 temporary directory created
     for the session: the appliance writes the password into it just before each ssh call and
     closes it after, and an `SSH_ASKPASS` helper (`SSH_ASKPASS_REQUIRE=force`) reads it. The
     environment carries only the FIFO's path. The directory is removed when the session ends.
     The password is never in argv, the environment, a file's contents, the ledger, a log, an
     exception or output.
   - (amended 2026-11-27, op: OpenSSH closes inherited descriptors, so an inherited pipe cannot
     reach the helper)
   - (amended 2026-11-30, op: on the board, a pasted key is written to a 0600 temp file in a fresh
     0700 dir for the session only, then zeroed and removed, so "never copied" is relaxed for that
     path only (0073 r5).)
2. **Host key.** `--host-key SHA256:...` must equal a key the `discovered` row recorded for that
   address and must still be served (re-scanned at import). The import's ssh calls use a temporary
   known_hosts that holds only that key, with `StrictHostKeyChecking=yes`. A mismatch is refused
   before any authentication.
3. **Facts** read in the login session: `id -u`; `/etc/os-release` (0052 r4 forms; only debian
   12/13 and ubuntu 22.04/24.04 are accepted, written to config `os` as `debian-12`, `debian-13`,
   `ubuntu-22.04`, `ubuntu-24.04`; anything else refuses); `$SSH_CONNECTION` (the first field is
   the appliance address as the host sees it); the target MACs (`identity.target_macs`).
4. **Privilege** (§12.1). `id -u` is 0, or `sudo -n true` succeeds AND `sudo -n -l` contains
   `(ALL : ALL) NOPASSWD: ALL` or `(ALL) NOPASSWD: ALL`. Otherwise the import refuses with exactly
   what is missing ("user u cannot run sudo without a password" / "user u's sudo rights are not
   NOPASSWD: ALL").
5. **Key.** `ssh-keygen -q -t ed25519 -N '' -C autohotfix-<id> -f <keys_dir>/host-<id>.key` gives a
   private key with mode 0600 and the `.pub` beside it.
   - The line installed is `from="<appliance addr>",restrict <pub>` into
     `~<ssh_user>/.ssh/authorized_keys`.
   - It is installed by one fixed script (the line on stdin) that creates `.ssh` 0700 and the file
     0600 if missing, takes `authorized_keys.bak.<YYYYMMDD>-autohotfix` before the first change,
     and appends only if the exact line is absent.
   - It never edits or removes any other line.
6. **Verify.** A new ssh with the new key only (`IdentitiesOnly=yes`, `PasswordAuthentication=no`,
   `BatchMode=yes`) runs `id -u` and must return the same uid. A verify failure removes exactly the
   installed line (the same fixed-script pattern), deletes the local key pair, and the import fails.
   - (amended 2026-12-05, p27 G5, G3 re-review minors: the re-key's read of authorized_keys
     finds a line by its `autohotfix-<id>` comment OR by the appliance's key, so a line with the
     key in another form (an extra word, another comment) is refused with the exact line to put
     in its place, never taken for a missing line; installing a missing line runs the import's
     privilege check first.)
7. **Write.** The host doc has `approved: false`, `low_risk_during_watch: false` (amended
   2026-12-05, launch review B7: was `true`; see 0058), `sudo` = (uid is
   not 0), `os` from r3, and windows defaults `deploy [["01:00","05:00"]]`,
   `reboot [["03:00","04:30"]]`, tz from `--tz` (required).
   - No config versions exist: all hosts verified in this import are written as v1 via `bootstrap`
     (the first approval, §12.6).
   - Otherwise each host is one proposal at `hosts[<id>]`, source `import`.
   - 7a. **Known hosts.** After the verify passes, the pinned key is appended as
     `<addr> <type> <base64>` to the `--known-hosts` file that later runs use, if that exact line
     is absent. Any other line for that address with a different key refuses the import
     ("known_hosts already has a different key for \<addr>"). The file is created 0600.
8. **Ledger.** `host_imported` {host, addr, user, uid, os, key_sha256, from_addr}. A failed import
   writes `host_import_failed` {addr, step, why} with no secret material.
9. **Host id.** `h_` + 8 lowercase hex (`secrets.token_hex(4)`), re-drawn on collision. An address
   already in config refuses ("already imported as \<id>").

(amended 2026-12-05, launch review B3 / r6: an address change cuts every imported host off, because the key line pins `from=` to the address the host saw. The pin stays exact (never a subnet, never dropped). Three additions:
- **Re-key** (`importer.rekey`) re-imports ONE configured host: same id and key, new `from=`. A read-only script (`INSPECT_SCRIPT`, constant like the others) lists the lines whose comment is `autohotfix-<id>`. Exactly one, of the appliance's shape and with this host's key, or it is refused with the reason and nothing is changed. Order: add the new line, prove it with a fresh login, then remove the old line verbatim (REMOVE_SCRIPT). A failed proof removes the new line again and keeps the old one. A line that already allows the current address is proven and left. Rows `host_rekeyed` / `host_rekey_failed` (step `rekey`) with `from_addr` and `old_from_addr`. A `host_rekeyed` row supersedes the host's `host_imported` row for `importer.access`.
- **Forget host key** (`known_hosts.forget`) removes every line for one address, all key types, under the file's flock, rewritten atomically. A line also naming another host, a wildcard or a marker is refused with nothing removed. The next re-key or import shows the new fingerprint for confirmation and pins it, as before. The conflict refusal names this action.
- (fix round 1, P27-2) **NAT:** the `host_imported` and `host_rekeyed` rows also record `appliance_addr`, the appliance's own source address towards the host (`ip -j route get <host>`: prefsrc; omitted / null when unreadable). `from_addr != appliance_addr` is "through NAT": never named cut off. **Lines read exactly:** `INSPECT_SCRIPT`'s output is split on `\n` only; a line holding any other control character (CRLF `\r`, `\x0b`, `\x0c`, `\x1c`-`\x1e`, `\x85`, ...) is refused with nothing changed. `remove` answering `absent` is `old_removed: false` with a note. **Resume:** exactly {the old line, the new line} proves the new line and removes the old one (`resumed: true`). **Rebuilt host:** no line is refused with the exact line to paste, unless the same re-key carries the person's fingerprint for a forgotten host key (the only case `fp` is accepted): then the line is installed and proven like an import (`installed: true`, `old_from_addr: null`). The known_hosts rewrite also fsyncs its directory.
- `undo.steps` and the reject text never ask the person to edit an appliance file: they name Forget host key on the board, and the known_hosts path only as the no-board fallback.)

## Tests

- The password never appears in any recorded argv, env or ledger (a sentinel password grepped
  across every FakeRunner call, ledger row and exception text).
- A host-key mismatch sends no credential.
- Each privilege miss gives its message.
- A verify failure removes the line and the local key.
- A second import of the same address is refused.
