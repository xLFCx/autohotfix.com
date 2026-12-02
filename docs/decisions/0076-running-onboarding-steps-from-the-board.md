<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0076 Running the onboarding steps from the board

Status: accepted (op 2026-12-01) · Area: I. Onboarding

## Decision

The board runs the four onboarding steps that still printed a shell command: `discover` and
`inventory` from Setup, `observe start` and `observe propose` from Observation. Each does what the
CLI subcommand does, stores the same rows, and gives one address-free message.

## Why

After plan 22 a person can import hosts, add a Proxmox connection, choose a safety net and sign
off from the board, but these four steps needed a shell. Op choices 2026-12-01: Setup slice 5 is
plan 23; approach A (the slow steps run inside the request, like import, 0073). The `inf` fix of
plan 22 final review ruling 2 is carried in (r8).

## Rules

1. **Enabling.** `discover` and `inventory` exist only when `board serve` was given the three
   flags of 0073 r1 (one switch: "this board may reach other machines"). Without them both POSTs
   are 404 with the body unread, and `/setup` is byte-identical to before this decision.
   - The observe actions (r4) are ordinary 0069 actions: always present when a config version
     exists.
   - The discover and inventory forms exist only in the unmasked view. Masked, Setup says
     `unmask to scan` and `unmask to run inventory`. Observation shows host ids only and is
     unchanged in that respect.
   - (amended 2026-12-02, op: on a front request (0077 r3) `--keys-dir --known-hosts` are enough for these two forms; `--import-without-tls` still controls the tunnel (0077 r5).)
2. **Discover.** `POST /act/discover`, fields `cidr` (0–4 lines, each an IPv4 CIDR the CLI
   accepts), `own` (checkbox), `by`, `reason`, CSRF.
   - Admitted with no config version (discover precedes import). Taken under the setup lock
     (r6).
   - HTTP 400 naming the field, before any scan: none of `cidr`/`own` given, a bad CIDR, more than
     4 lines, or the typed ranges alone planning over 4096 addresses
     (`cidr: more than 4096 addresses`). The own subnets are only known during the run: typed and
     own together over 4096 is `discover did not run: scan too large: <n> addresses, limit 4096`,
     as the CLI. `own` with no own subnet found scans what was typed, as the CLI: outcome `ok`,
     and with nothing typed `0 addresses scanned`. An overlap with the appliance's own subnet is
     scanned once per address (the CLI's plan dedup).
   - The scan and the store are one function shared with the CLI (`discover.run_scan`); the CLI
     passes no `keep_going` and behaves as before. The board looks the CLI's factories up at call
     time, so one monkeypatch fakes both.
   - Stop and deadline: `keep_going()` (the stop event and the 600 s deadline) is checked before
     the scan and before each `ssh-keyscan`.
     - Before the scan: did_not_run, nothing stored.
     - After the probes returned: the probes are kept, never dropped. Each SSH host whose key scan
       was skipped gets the why `key scan not run: the board stopped or hit its 10-minute limit;
       scan again`, and the outcome stays `ok`. `discover_run` keeps its two outcomes.
     - The probe pass itself is not interrupted. The README says a large scan can outlast the 120 s
       stop wait.
   - Message: `discover: <n> addresses scanned, <k> with SSH; see the Discover table`, plus
     `; <s> key scans skipped; scan again` when some were skipped, or
     `discover did not run: <reason>`. The reason is the CLI's text (the `discover_run` row's
     `reason`, or the error's type name), with every address masked, then passed through
     `redact.free`.
3. **Inventory.** `POST /act/inventory`, from a new "Inventory" section on Setup (unmasked view,
   a config version must exist).
   - One checkbox per target: the config's hosts and the hosts only in an open `hosts[<id>]`
     proposal, ids in config order, all ticked. Inventory only reads hosts and writes proposals.
     Fields: the ticked ids, `by`, `reason`.
   - HTTP 400 naming the field: no host ticked, an id not among the targets. No config version:
     refused (303), nothing written.
   - The per-host loop is one function shared with the CLI (`inventory.run_hosts`), with
     `keep_going()` checked before each host. Hosts not reached are `not_started`, with no ledger
     row. A missing key file or an unreadable Proxmox secret is that host's note and outcome as on
     the CLI, never a stop of the run and never a 500.
   - Message (ids through `redact.free`): `inventory: <p> passed, <d> did not run, <n> not started
     (<ids>); approve the proposals on Proposals`. Per-host detail stays in the ledger rows, Runs
     and the Next steps list.
4. **Observe actions.** Two more actions in `_act.ACTIONS`, both with `back` admitting
   `/observation`.
   - `observe_start`: fields `host`, `hours`, `by`, `reason`. `hours` matches
     `^[1-9][0-9]{0,2}$` and is 1–720 (default 48 in the form). `48.0`, ` 48`, `1e2`, `0` and
     `721` are 400 naming `hours`; an unknown host is 400 naming `host`. Message
     `done: observation of <host> started for <h> h`.
   - `observe_propose` (field `host`) and `observe_propose_all` (no fields besides `by`,
     `reason`): the board has two actions here.
     - `observe_propose` runs `propose_host` for that host, finished or not, as `--host` does.
     - `observe_propose_all` runs it only for hosts whose period has ended (`host_status`
       complete), so one click never writes a refusal row for every unfinished host. With none
       finished it is a 303 with `refused: no finished observation period` and nothing written.
     - Message: `done: ` and one part per host joined by `; `: `<host> proposed (#<p>)`,
       `<host> equal`, `<host> refused: <why>` (`why` is propose's fixed text) or
       `<host> did not run (<Type>)`. As in every 0069 action, a refusal that wrote nothing is
       `refused: <why>`.
   - The Observation page replaces the printed command with a form per unobserved host ("Start
     observing for [48] h"), a "Propose windows" button per host whose period has ended, and one
     "Propose for all finished" button at the top. For an already observed host the form says
     `restart observation (the current period is discarded)`; a restart moves `period_start`, as
     the CLI does.
   - `observe.start` and `propose_host` are not widened.
5. **Ledger.** The shared functions write the rows the CLI writes today, byte-identical. The board
   adds one row per submit, after the library call's own rows: `board_discover`,
   `board_inventory`, `board_observe_start` (host, hours) and `board_observe_propose` (hosts,
   outcomes, proposal ids).
   - Each payload has `by`, `reason` and `via: "board"`; the discover and inventory rows also
     carry counts and the outcome. No row carries an address or a CIDR.
   - The CLI's rows carry no `by`; this keeps them unchanged and records the required `reason`
     (0069 r3).
6. **One setup lock; stop and deadline.** discover and inventory go through the setup lock of 0073
   r6 (non-blocking; busy is 303 to `/setup` with the shared busy text, body unread), so import, a
   connection check, discover and inventory never run together.
   - The busy text becomes `another setup job is already running (import, connection check,
     discover or inventory)`.
   - `DEADLINE_S` is 600 and `ctx.import_stop` is the stop event. `board serve` shutdown (0073
     r10) sets it and waits up to 120 s for the lock. `cidr.LIMIT` (4096) is unchanged.
7. **Messages and masking.** A one-shot message, a log line or a `board_*` row carries counts,
   host ids through `redact.free`, and fixed reasons; never an address, CIDR, hostname or command
   output. One log line of counts per slow action, as 0073 r13: `board: discover <outcome> <n>
   addresses <k> ssh` (`-` for a count not reached) and
   `board: inventory <p> passed <d> did_not_run <n> not_started` (`board: inventory did_not_run`
   when no host was run). Addresses
   stay on unmasked `/setup` only.
8. **The `inf` fix.** `_proxmox_disks._int` and `_active` map `OverflowError` (`1e999`, `inf` in
   the JSON) and `ValueError` from a non-finite float to the `HvFailed` their other bad-field
   cases raise, so `guest()` reports a fixed reason instead of raising out. A fractional negative
   `avail` is unusable, as a negative one has been since plan 22 (0075 r1).

## Alternatives

- **B. A background job with a status row on Setup.** Nicer for long runs, but it needs job
  state, restart and shutdown handling. Rejected by the op.
- **C. The board prints a ready-to-paste command with the person's values.** No shell is
  removed. Rejected.

## Tests

- The CLI tests for discover, inventory and observe pass unedited; CLI output and ledger payloads
  are byte-identical.
- Discover: no flags is 404 and `/setup` unchanged; masked has no form; no config version is
  admitted; each 400 names its field and probes nothing; over 4096 is 400 before any connect;
  a busy lock is 303 with the body unread; stop before the scan stores nothing; stop or deadline
  after the probes keeps them with the skipped why and outcome ok; no address in message, log,
  ledger row or any response body.
- Inventory: no flags is 404; no config version is refused; no host or an unknown id is 400; stop
  and deadline leave the rest `not_started` with no row; a proposal-only host runs; a missing key
  is per host.
- Observe: hours shapes, unknown host, restart of a running period, propose per host and for all
  finished, `board_observe_*` rows with `by` and `reason`, the page forms.
- Lock: discover during import, and inventory during discover, get the busy 303.
- Proxmox: `inf`/`1e999` on a disk storage or the backup storage, and `-0.5` avail, give
  `HvFailed` or an unusable target, never another exception.
