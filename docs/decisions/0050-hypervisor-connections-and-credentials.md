<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0050 Hypervisor connections and credentials

Status: accepted (op 2026-11-26) · Area: H. Self-protection

## Decision

Hypervisor access is declared in an optional top-level `hypervisors` list, each connection with an
`id` and a `kind` (`proxmox`, `vmware` or `hyperv`). A host names its guest in `host.hypervisor`.
Secrets live in files, never in config. Server identity is pinned, never trusted by name.

## Why

A connection that can snapshot and revert guests is as powerful as a root login. Its secret must
follow the rules of 0044, and a man in the middle must not be able to receive it.

## Rules

1. **Connections.** proxmox: `url` (`https://<host>[:port]`, no path, query or userinfo),
   `token_id`, `tls_fingerprint`; secret `<secrets_dir>/proxmox-<id>.token`. vmware: `url` (same
   rules; ESXi or vCenter), `user`, `tls_fingerprint`; secret `<secrets_dir>/vmware-<id>.password`.
   hyperv: `addr` (host name or IP), `ssh_user`; key `<secrets_dir>/hyperv-<id>.key`, with the host
   key already in the run's `--known-hosts`.
2. `tls_fingerprint` is the SHA-256 of the server certificate (DER bytes), 64 hex digits; colons and
   case are ignored.
3. **`host.hypervisor`.** `kind` must equal its connection's kind and `cluster` must name a
   `hypervisors[].id`, else a config `Failure`. proxmox requires `vmid`, `node`, `guest_type`;
   vmware requires `vm` (the VM's `instanceUuid`); hyperv requires `vm` (the VM's `VMId` GUID). A
   field that belongs to another kind is a `Failure`.
4. **Secrets** are regular files, mode 0600, owned by the running user (0044); `run` takes
   `--secrets-dir`. They never appear in config, ledger, argv, logs, exceptions or output.
5. **TLS (proxmox, vmware).** The peer certificate's SHA-256 must equal the pin before any request
   byte is sent. No CA trust, no hostname check, no fallback. A mismatch is did_not_run "\<kind>
   certificate does not match the pinned fingerprint". Hyper-V uses strict SSH host-key checking.
   - (amended 2026-12-01, op: the board may read a certificate unpinned for display only, to show its fingerprint for the person to confirm (0074 r2). Nothing is sent on that connection.)
6. **Least-privilege roles** are documented in the README. Proxmox: `VM.Audit`, `VM.Snapshot`,
   `VM.Snapshot.Rollback`, `VM.Backup`, `VM.PowerMgmt`, `Datastore.Audit`,
   `Datastore.AllocateSpace`, `Sys.Audit`. VMware: the create, remove and revert snapshot
   privileges plus read-only. Hyper-V: a "Hyper-V Administrators" member with OpenSSH access.

## Tests

- Each kind's required and foreign fields, a kind mismatch and an unknown `cluster` are `Failure`s.
- A secret file with the wrong mode, type or owner is refused; no secret text reaches any output.
- A certificate that differs from the pin sends no request bytes (checked with a real local TLS
  server when `openssl` is available).

## Amendment 2026-12-22: a Proxmox task that ends with warnings

A Proxmox task whose exit status is `WARNINGS: <n>` completed. It counts as done, as it does in
Proxmox itself; any other status than that and `OK` is a failure.

## Amendment 2026-12-22: a failed read of a task's status

While waiting for a Proxmox task, a status read that fails (a timeout, a reset, an HTTP error)
says nothing about the task. It is read again until the reads have failed for 2 minutes in a row
or the task's own limit passed; only then does the wait fail (and a running backup is stopped). A
certificate that is not the pinned one ends the wait at once.
