<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0074 Board hypervisor connection

Status: accepted (op 2026-12-01) · Area: I. Onboarding

## Decision

The person can add a Proxmox connection from the board's `/setup` page. The board reads the
server's certificate, the person confirms its fingerprint, and the person types the API token.
The board proves the token works, lists the storages it can see, writes the secret file and
adds a `hypervisors[<id>]` proposal that the person approves on Proposals. One submit adds one
connection.

## Why

After 0073 the only onboarding step that still needed a shell was a hypervisor connection: a
`proposals add --path 'hypervisors[<id>]'` value plus a hand-made 0600 secret file. The op chose
to do it from the page (op 2026-12-01: plan 21, connection only, Proxmox only, two steps). Once
the proposal is approved, `inventory` proposes each host's guest block by itself (0055).

## Rules

1. **Scope.**
   - Proxmox only, and the connection only. VMware and Hyper-V stay CLI-only.
   - Not in scope: choosing a backup storage or `pre_risky` per host, and editing, replacing or
     removing an existing connection or its token.
   - `GET /setup` stays read-only and makes no live hypervisor call (0072 r1).
2. **Step 1, `POST /act/hv_cert`.** Fields: `url` and the CSRF token.
   - The URL must pass the config's `https://<host>[:port]` check (0050 r1). Any port is allowed.
   - The board opens one TLS connection with a 10-second timeout and sends no request byte. It
     takes the SHA-256 of the peer certificate (DER) and closes the connection.
   - It stores `{url, fingerprint}` as the session's pending certificate. This is held on the
     server, replaced by the next read, and dropped on logout or when the session expires. The
     reply is 303 to `/setup`.
   - A URL that fails the check above is HTTP 400 naming `url`, and no connection is made.
   - Every connection failure (refused, timeout, TLS error, no certificate) gives the same 303
     message, "could not read a certificate from that URL". It has no address and no exception
     type name, so the text is identical; a refused connection still returns sooner than a
     filtered one, so the timing can tell them apart. Only a logged-in admin can use the step.
   - A `hv_cert` POST with an empty `url` clears the pending certificate.
   - One read runs at a time. A second one gets 303 and "a certificate read is already
     running". `hv_cert` has its own lock and does not take the setup lock of r8.
   - No ledger row: a read has no effect.
3. **The form.** It sits in the Hypervisors section, in the unmasked view only, and only when a
   config version exists.
   - Before step 1: one field `url` and a "Read certificate" button.
   - With a pending certificate: the URL (fixed text plus a hidden field) and the fingerprint
     in uppercase colon-hex. Then a checkbox `fp_ok`, "This matches the fingerprint Proxmox
     shows (Datacenter, node, System, Certificates)", and an optional text field `fingerprint`,
     "or paste it". Then `id`, `token_id`, `secret` (type=password, autocomplete=off), `by`,
     `reason` and an Add button. A "different URL" link clears the pending certificate.
   - Masked view: "unmask to add a connection". No config version: "import a host first".
   - A failed submit never refills the secret field.
4. **Step 2, `POST /act/hv_add`: validation and probe.**
   - **Routing.** The action is routed before the shared form parser. Its body limit is
     `HV_MAX_BODY`, 4096 bytes (above it, 413). The body reader of 0073 r5 is reused, taking the
     set of fields to hold as bytearrays. `secret` is read into a bytearray and wiped in a
     `finally`. Surrounding ASCII whitespace on the secret is stripped in place first.
   - **Validation before any connection.** A bad field is HTTP 400 that names the field and
     never its value.
     - `url` passes the check of r2 and equals the pending certificate's URL.
     - Exactly one of `fp_ok=yes` (the fingerprint is the pending one) or `fingerprint` (64 hex
       digits, colons allowed, equal to the pending one, else 400 "differs from the certificate
       read: read it again").
     - With `fp_ok`, the hidden field `fp_shown` (the fingerprint the form showed, colons
       optional, any case) must be present once and equal the pending one, else the same 400
       `fingerprint: differs from the certificate read: read it again`, so a page left open
       across a second read of the same URL cannot confirm a certificate the person never saw.
     - `id` passes `HOST_ID_RE` and is not a connection in config or in an open
       `hypervisors[...]` proposal.
     - `token_id` has the form `user@realm!tokenname`.
     - `secret` is 1 to 256 bytes, each in 0x21 to 0x7E. Whitespace inside it is 400.
     - `by` and `reason` follow 0069 r3.
     - `--secrets-dir` is a directory (not a symlink), owned by the board's uid, mode 0700;
       else 400 "secrets dir is not this user's 0700 directory" (r12).
   - **Probe.** The board connects pinned to the fingerprint (0050 r5) with the token header,
     through the existing `PveApi`: `GET /version` (proves the certificate and the token), then
     `GET /nodes`, then `GET /nodes/<n>/storage` per node, giving name, type, content and
     active.
   - **Failures.** No token file and no proposal remain after any of them. Each is 303 to `/setup` with a message
     prefixed `hypervisor <id>: `, and each writes a `hypervisor_add_failed` row (r9).
     - pin: "the certificate changed since it was read; read it again". The pending
       certificate is dropped.
     - token (a 401 or 403): "the token was refused".
     - api (any other API failure): "cannot reach the API: \<fixed text>".
     - deadline: "stopped: the 90-second limit was reached or the board is stopping; nothing
       written".
     - write: "cannot write the token file: \<fixed text>".
     - proposal: "proposal refused: \<text>; the token file was removed".
   - **Zero storages.** The connection is still added, and the message says "the token sees no
     storages: check Datastore.Audit".
   - **Time bound.** At most 16 nodes are listed (`MAX_NODES`); with more, the message says
     "first 16 nodes listed". Each call has a timeout of `max(1, min(30, seconds left))`. An
     overall deadline of 90 seconds (`HV_DEADLINE_S`) and the board's `import_stop` event are
     checked before each call. A cut ends as `hypervisor_add_failed` with nothing written.
     The 90-second bound is checked before each call only; each call's socket timeout bounds
     each read, not that call's total time.
5. **Writes, in this order.**
   1. The secret file `<secrets-dir>/proxmox-<id>.token`, mode 0600, holding exactly the secret
      bytes with no newline. It is written through a temp name, fsync and rename (the pattern
      of `auth.write_password`). It is refused if the path exists and is a symlink or not a
      regular file. An existing regular file is overwritten: validation has shown that no
      connection and no open proposal uses the id, so it is a leftover of a rejected proposal.
   2. `person_propose(path="hypervisors[<id>]", value={id, kind: "proxmox", url, token_id,
      tls_fingerprint}, by, reason, via="board")`. The fingerprint is stored in colon-hex.
      Evidence gains `storages: [{node, storage, type, content, active, snapshot, backup}]`
      through an optional `extra_evidence` argument, so the CLI's evidence stays byte-identical.
      The Proposals page shows one line per storage for such evidence, with no address.
   - If step 2 refuses, the secret file just written is removed. On success the pending
     certificate is dropped, but only while it is still the one this submit used.
   - The id check of r4 is repeated right before step 1, under the board's writer lock; if
     the id was taken during the probe, nothing is written and a `hypervisor_add_failed` row
     (step `write`) says "the id was taken while the token was checked". The CLI holds no board
     lock, so a window of milliseconds remains. If that re-check cannot read the config or the
     open proposals, the row (step `write`, why = the exception type) says "cannot tell whether
     the id is free: \<type>; nothing written". If `person_propose` raises, the token file is
     removed and the row is step `proposal`, why = the exception type.
   - A board killed mid-write (a second Ctrl-C, SIGKILL) can leave the temp file
     `.proxmox-<id>.token.<16 hex>.tmp` holding the secret; `board serve` removes such files at
     start (regular files of its own uid only, links never followed) and logs
     "board: removed \<n> leftover token temp file(s)".
6. **Storage roles.** Shown for information only; choosing per host is a later slice.
   - `snapshot`: the storage type is in the always-capable set of the Proxmox disk check, or
     is file-based ("qcow2 only").
   - `backup`: `backup` is in the storage's content.
7. **The message.** It carries no address:
   `hypervisor <id>: token works; <k> storages seen (<names with roles>); proposal #<p> added:
   approve it on Proposals, then run inventory`. Storage names are customer labels and pass the
   free-text redaction (0069 r5). Proxmox storage and node ids may embed an IPv4 literal (e.g.
   `nfs-192.0.2.10`); only addresses the board knows are redacted, so such an embedded address
   can appear on Proposals and in the message. This is a known residual.
8. **Enabling and the shared lock.**
   - `hv_cert`, `hv_add` and the form exist only when `board serve` has the flags of 0073 r1
     (`--keys-dir`, `--known-hosts`, `--import-without-tls`). `--import-without-tls` is the
     acknowledgement that the path to the board is encrypted, for any credential form.
     Otherwise `/setup` is byte-identical to slice 1 and both POSTs are 404, body unread.
   - With no config version, both actions are 303 and "not set up yet: import a host first",
     with nothing read and nothing written. A config that cannot be read is 303 and "cannot
     tell: \<why>", with nothing written.
   - `hv_add` takes the same non-blocking lock as `import` (0073 r6). A busy lock gives 303
     and "an import or connection check is already running", body unread.
9. **Ledger.** One row per `hv_add` outcome after validation, a pin mismatch included.
   - `hypervisor_added`: `{id, proposal, storages, by, reason, via: "board"}`, where
     `proposal` is the proposal id and `storages` is the count.
   - `hypervisor_add_failed`: `{id, step, why, by, reason, via: "board"}`. `step` is one of
     `pin`, `token`, `api`, `deadline`, `write`, `proposal`. `why` is the fixed `ProbeFailed`
     or `SecretsDirProblem` text, or an exception type name.
   - No URL and no secret in either. CLI payloads are unchanged.
10. **Setup rows.** The Hypervisors table also lists open `hypervisors[...]` proposals as
    "proposed (#\<p>), approve on Proposals", with the value's own `kind` when it is one of
    proxmox, vmware, hyperv, else "-". Their URL follows `/setup`'s own address rules
    (0072 r3): shown unmasked, hidden with `?mask=1`.
11. **README.** A section "Adding a Proxmox connection from the board" gives the token role
    (from the least-privilege list of 0050 r6), where Proxmox shows the fingerprint, and that
    the engine must use the same `--secrets-dir`.
12. **Same user, and the str-copy limit.**
    - The board writes the token file as its own uid, and the engine accepts it only when it
      runs as that same user (0044). So board and engine run as one user with the same
      `--secrets-dir`, and `hv_add` refuses as in r4 when that directory is not owned by the
      board's uid with mode 0700. The README "Which user" says so.
    - `PveApi` and the file writer take `str`. The token's immutable copies are the documented
      0053 limit, as for the import password. Nothing in `hypervisor/` that the CLI shares
      changes.

The token secret appears in no argv, environment, ledger row, proposal value or evidence,
stderr line, page, header, message or exception text. The only file it may appear in is
`proxmox-<id>.token`. The token is sent only through the pinned connection; a mismatch sends no
request byte. The board changes configuration only through a proposal (0070).

## Tests

- A sentinel secret appears nowhere but the token file: not in any fake connect or request
  except the Authorization header, ledger rows, proposals (value and evidence), stderr, any
  response body or header, the stored message or exception text. The file is 0600 and holds
  exactly the secret.
- Pin: a fake server whose certificate changes between step 1 and step 2 gets no request byte
  with the token, and nothing is written.
- Each 400 case names its field and makes no connection. An id in config or in an open
  proposal is 400.
- Token refused (401) and an API failure: no file, no proposal, a `hypervisor_add_failed` row.
- A proposal refused after the file write: the file is gone.
- A leftover file with no connection or proposal is overwritten; a symlink at the path is
  refused.
- Without the flags: `/setup` is byte-identical to slice 1 and both POSTs are 404. The masked
  view has no form and no address. With no config version: "import a host first" and both
  actions refused.
- Busy lock: `hv_add` during an import gets the busy 303.
- An approved board proposal loads through the validated loader, and `backend_for` reads the
  secret file.
- Deadline and stop: a fake clock past 90 seconds, or `import_stop` set, leaves no file and no
  proposal; 17 nodes list 16.
- A pasted fingerprint different from the read one is 400 with no connection; a pin mismatch
  writes a failed row.
- `fp_ok` with a missing `fp_shown`, or one from an earlier read of the same URL, is 400 with
  no connection.
- A leftover token temp file is removed at `board serve` start; a symlink, another user's file,
  another name and the live token file are kept.
- The id re-check raising, and `person_propose` raising, each write their own failed row.
- `hv_cert` failures (refused, timeout, TLS error) all give the identical message; a second
  concurrent read is refused.
- A secrets dir not owned by the board's uid or not 0700 refuses before any connection.
- CLI tests are unchanged and green; `proposals add` evidence is byte-identical.
