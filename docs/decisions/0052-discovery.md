<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0052 Discovery

Status: accepted (op 2026-11-27) · Area: I. Onboarding

## Decision

Discovery finds SSH hosts on the networks you give it, without logging in, and records what it saw.

## Why

Onboarding starts with knowing what is on the network. A scan that never authenticates and never
writes config cannot change a host, and a result is only a hint until a person imports it.

## Rules

1. **Scope.** The CIDRs given with `--cidr`, plus with `--own-subnets` the appliance's own IPv4
   subnets (from `ip -j -4 addr`, excluding loopback and link-local).
   - At most **4096 addresses** per scan in total. More is refused before any packet is sent
     ("scan too large: N addresses, limit 4096").
   - Network and broadcast addresses are skipped for prefixes shorter than /31.
   - IPv6 CIDRs are refused in v1.
   - (amended 2026-12-01, op: the board also runs discover, from Setup, through the same shared scan-and-store function (0076 r2). Typed CIDRs and `own` follow this rule; a key scan the board skips on stop or its 10-minute limit is recorded in `why`.)
2. **Probe.** A TCP connect to port 22 with a **1.5 s** timeout, at most **64** connects at once.
   Then read the identification line: at most 255 bytes, within 3 s, starting with `SSH-2.0-`. A
   port that is open but sends no valid line is recorded `ssh: false` with the reason.
3. **Host keys.** `ssh-keyscan -T 5 -t ed25519,ecdsa,rsa -p 22 -- <addr>` (argv). Each key is
   recorded as `{type, sha256}`, where sha256 is OpenSSH's `SHA256:<base64>` form of the key blob.
4. **OS guess** from the banner's comment: `Debian-...+deb12...` is debian-12 and `+deb13` is
   debian-13; `Ubuntu-3ubuntu...` with the OpenSSH major mapped (8.9 is ubuntu-22.04, 9.6 is
   ubuntu-24.04). Anything else is `unknown`. A guess is a hint only; import reads `/etc/os-release`.
5. **MAC.** After the scan, the neighbour table (`ip -j neigh`) gives the MAC for addresses on the
   appliance's own L2 segments. Other addresses have none.
6. **Storage.** Results are upserted by address into the `discovered` table with `seen_at`. They
   are never config and never a proposal.
7. **Errors.** A scan error for one address never fails the scan. A local failure (no `ip`,
   `ssh-keyscan` missing) is did_not_run for the scan, with the reason.

## Tests

- The 4096 cap is refused before any connect; a /30 probes 2 addresses.
- Banner parsing: Debian 12, Debian 13, Ubuntu 22.04, garbage, a timeout.
- A key fingerprint equals `ssh-keygen -lf`'s form for a fixed key.
- IPv6 is refused.
