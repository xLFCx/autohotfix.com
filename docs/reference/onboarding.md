# Onboarding: discover, import, inventory, proposals

A host reaches the config in four steps. Only `import` logs in with a person's credential,
and nothing is patched on a host until a person approves it, unless a person turns on its
`low_risk_during_watch` (off by default, see [Watch mode](watch-mode.md)): then the changes that need
no restart, reload or reboot apply before sign-off.

A new appliance first creates its state DB, paired with its config dir. `init` refuses a
path where anything exists (a file, a symlink or a directory), and never opens it; every
other command refuses a state DB that `init` or an import did not make:

```sh
autohotfix init --state S --config-dir C
```

`init` writes one random id into the state DB and into `C/state-id` (0600), creating C
(0700) if it does not exist. It refuses a C that already holds a config version or a
`state-id`: that config dir belongs to another state DB, so use its `--state`. Every command
that takes both `--state` and `--config-dir` checks the pair before it opens the state DB,
and refuses a swapped one ("paired with another config dir") or one where only one side has
an id (decision 0059). A state DB and config dir made before this check carry no id; they
still run, and `pair` pairs them once (it refuses when either side already has an id):

```sh
autohotfix pair --state S --config-dir C --by alice
```

Two such pre-check pairs swapped with each other are not detected until `pair` has been run
on each (neither side carries an id to compare yet): run `pair` on every legacy pair.

1. **Discover** scans for SSH and never logs in or writes config:

   ```sh
   autohotfix discover --state S --cidr 192.0.2.0/28 --json
   ```

   Each host with an SSH banner is printed with an OS guess from the banner and the SHA-256
   fingerprints of its host keys. Every probed address is stored, so `discovered list` shows
   them again later. Or use the board: see
   [Discover and inventory from the board](board.md#discover-and-inventory-from-the-board).
2. **Import** installs the appliance's own key, one per host:

   ```sh
   autohotfix import --state S --config-dir C --keys-dir K --known-hosts F --tz UTC \
     --user admin --host-key 192.0.2.10=SHA256:<fingerprint discover printed> \
     --password-stdin 192.0.2.10
   ```

   Use `--password-stdin`, or no flag for a prompt with no echo, or `--login-key <file>` for
   your own key, which is read in place. The host key must be one that discovery recorded
   and that the host still serves, so a key is confirmed by you, never trusted on first use.
   The credential is used for this one session. It never reaches argv, the environment, a
   file, the ledger, logs or output.
   - **Privilege.** The login user must be root, or have `sudo` with `NOPASSWD: ALL`; the
     import checks with `sudo -n true` and `sudo -n -l`. Anything less is refused with what is
     missing. Only Debian 12/13 and Ubuntu 22.04/24.04 are accepted.
   - **The key line.** It is appended to `~<user>/.ssh/authorized_keys`, restricted to the
     appliance's address as the host sees it:

     ```text
     from="192.0.2.1",restrict ssh-ed25519 <key> autohotfix-h_1a2b3c4d
     ```

     Before the first change the file is copied to `authorized_keys.bak.<YYYYMMDD>-autohotfix`.
     A missing `~/.ssh` (0700) and file (0600) are created. No other line is ever edited or
     removed. A fresh login with only the new key must answer the same uid, or the line is
     removed again and the import fails. The private key stays in `K/host-<id>.key`.
   - **Where it is written.** With no config yet, the imported hosts become version 1.
     Otherwise each becomes a `hosts[<id>]` proposal. An imported host is `approved: false`.
3. **Inventory** reads each host and writes proposals, never config:

   ```sh
   autohotfix inventory --state S --config-dir C --keys-dir K --known-hosts F --secrets-dir D
   ```

   It reads services, listeners, Python and Node.js trees under `/srv`, `/opt`, `/var/www` and
   `/home`, web servers, timers and crontabs. It proposes `trees`, `units` (pickup `restart`,
   ports by the unit's main process, and no precheck: add one with `proposals add`, below, or
   the unit form on the host's board page),
   `web` and `os`. With a hypervisor connection configured,
   it also proposes `hypervisor` for the one guest that shares a MAC address with the host,
   with `pre_risky: "snapshot"`, but only when every disk of that guest can take a snapshot.
   When none can, nothing is proposed for it and a note says why: add the block yourself
   with `proposals add` (below), with a backup storage or `pre_risky: "none"`. Connections are
   not proposed either: add the `hypervisors[<id>]` entry with `proposals add`. Anything it could
   not read is a note, never a guess. `--key F` (one key for every host) works in place of
   `--keys-dir`. Or use the board: see
   [Discover and inventory from the board](board.md#discover-and-inventory-from-the-board).
4. **Proposals** are approved or rejected by a person:

   ```sh
   autohotfix proposals list --state S --host h_1a2b3c4d
   autohotfix proposals approve --state S --config-dir C --base-version 2 --by alice 1 2 3
   autohotfix proposals reject --state S --by alice 4
   ```

   `list` shows each value (`--json` for the whole proposal and its evidence), and
   `discovered list --state S` shows what discovery saw. `--base-version` is the config
   version you reviewed against. `approve` exits:
   - 0 when it wrote the new version;
   - 2 on a refusal (unknown id, a proposal that is not open, a value that does not validate);
   - 3 when the config is no longer at `--base-version` (the message names the current one:
     review again);
   - 4 when writing failed part-way (the new version file may exist: check the config dir and
     `proposals list` before retrying);
   - 5 when an inventory or `proposals add` proposal was made against an older config
     version: run `inventory` again (or add it again) and approve the new proposals. Any
     config version written after an inventory run, by hand or by an approval, makes that
     run's open proposals stale.

   Rejecting an imported host's `hosts[<id>]` proposal does not remove its key: `reject` prints
   the steps (the `authorized_keys` line commented `autohotfix-<id>` on the host, then Forget host
   key on the board's Setup page; the key files in `K` are then unused).

**Values only a person chooses: `proposals add`.** Some things are never proposed by the
appliance: approving a host (`hosts[<id>].approved: true`, without which nothing is patched
unless its `low_risk_during_watch` is on),
a hypervisor connection, a host's `hypervisor`, `windows`, `reboot`, `reboot_group` and
`low_risk_during_watch`, a host's `apt.enabled`, `apt.exclude` and `apt.origins_off`, a
unit's `precheck`, `pickup` and `health`, and the alert channels (`global.notify`, the whole
list; never a channel's secret). Add each as a
`person` proposal, then approve it like any other:

```sh
autohotfix proposals add --state S --config-dir C --by alice \
  --path 'hypervisors[lab]' --value-file lab.json --reason "the lab cluster"
autohotfix proposals add --state S --config-dir C --by alice \
  --path 'hosts[h_1a2b3c4d].units[exampleapp.service].precheck' \
  --value '"/srv/exampleapp/venv/bin/python -I -c \"import exampleapp\""'
autohotfix proposals add --state S --config-dir C --by alice \
  --path 'hosts[h_1a2b3c4d].approved' --value true
autohotfix proposals add --state S --config-dir C --by alice \
  --path 'hosts[h_1a2b3c4d].apt.exclude' --value '["examplepkg*"]' --reason "held back"
autohotfix proposals approve --state S --config-dir C --base-version 2 --by alice 7 8 9 10
```

`proposals approve` re-checks every `person` proposal against the allowed paths and the
no-secret rule before it writes (decision 0060): a failing one is refused with exit 2, naming the
proposal and the rule, and stays open.

- **Before sign-off, give every unit a precheck.** Inventory proposes units without one, and a
  restart or drain pickup with no precheck is refused (decision 0016), so after sign-off every
  tree with such a unit is `refused`. Add `hosts[<id>].units[<name>].precheck` (a command that
  fails when the new code would not start), and if needed `.pickup` and `.health`, for each
  unit the host defines; the unit must already be in the config (approve the inventory
  proposals first). On the appliance, use the Units form on the host's board page.

- `--value` is JSON (`--value-file F` reads it from a file). Only the paths above are
  accepted (a unit's `<name>` must be a unit the host already defines); `hypervisors[<id>]`
  inserts the whole connection, or replaces the one with that id, and `hypervisors` without
  an id is refused.
- The newest config version must load with the value applied, through the same loader every
  command uses; a value that would not load is refused with the loader's message and nothing
  is recorded. `add` exits 0 when it recorded the proposal (it prints the `approve` command
  to run) and 2 on any refusal.
- A value with a key named `token`, `secret`, `password` or `private_key` (at any depth) is
  refused. Secrets never go in a proposal: for Proxmox, the connection holds `id`, `kind`,
  `url`, `token_id` and the certificate's SHA-256 as `tls_fingerprint`, and you still put its
  token secret by hand in `D/proxmox-<id>.token` (see [`--secrets-dir`](safety-nets.md#--secrets-dir)).
- The proposal records the config version it was checked against: once any other version is
  written, `approve` refuses it (exit 5), so add it again.

A hand-written version still loads: copy the newest `C/v<N>.json` with `umask 077 && cp -n`,
set `"version"` to N+1, `"approved_by"` and `"approved_at"`, and edit the copy.
[`docs/examples/config-next-version.json`](../examples/config-next-version.json) is a
complete example, version 2 after an import: one connection, one approved host (a test loads
it through the real loader). The newest version always wins and is never skipped: if it does
not load, every command refuses with the file and the problem, so fix it or move it away.
After any new version, run `inventory` again, since its earlier proposals are now stale.

**Lab coverage.** The opt-in lab suite (`tests/lab/test_onboard_lab.py`) runs on a real
Proxmox node:
- `init`, then discover of two /32s;
- a password import of an LXC container as a sudo user, into a fresh config;
- inventory proposing its pip and npm trees, a unit with its port, and the guest match;
- approving every proposal;
- a `--login-key` import of a VM as root, proved by a login with only the new key.

Each run removes its line again. Not covered on a real host: Ubuntu, web server vhosts
(unit tests only), and imports into an existing config.
