# autohotfix

Automatic, tested dependency patching for servers: autohotfix finds the Python and
Node.js environments on a host, applies security and maintenance updates, checks
that the services still work, and rolls back when they don't.

Scope covers pip and npm dependency updates, apt package updates, restarts of
services left running on stale libraries, and kernel reboots.

> Status: 0.1.1, the first release to be published (0.1.0 was tagged, never published).
> Only the newest release gets fixes; see [SECURITY.md](SECURITY.md) for how a fix reaches an
> appliance.

## Install the appliance

The appliance is a small Alpine Linux virtual machine. You install it from disk images and do
everything else in a browser: there is no shell and no SSH on it (decision 0078). It needs 2 vCPU,
2048 MB of memory and one network card on a network that can reach the hosts it will patch.

What the board cannot do yet (the steps exist only as CLI commands, and the appliance has no
CLI):

- add a VMware or Hyper-V connection (only Proxmox has a board form);
- rotate a Proxmox API token (the connection form refuses an id that is already configured);
- remove or change a hypervisor connection, or set or clear a host's `hypervisor` block by hand
  (the board only picks a safety net from what inventory found);
- un-approve or remove a host;
- clear a unit's precheck (propose `true` instead);
- edit a proposal's value, roll the config back, or set a host's `windows.deploy`, `apt` block
  or `reboot_group`;
- grant a waiver (`--allow-new`, `--allow-major`, `--waive-age`) or run a single lane;
- change the board password while logged in (the claim sets it; console `R` resets it, see
  [Forgot the password](#forgot-the-password)).

Everything else onboarding needs is on the board: import, inventory, sign-off, each unit's
pickup, precheck and health, a host's reboot policy and reboot window, Reboot now, the watch
toggle, the safety net, alert channels with their secrets and a test alert, and snapshot revert
(see [Finishing onboarding from the board](#finishing-onboarding-from-the-board)).

### Download the files

Take these files from the release page for the version you want (`V` stands for its version,
for example `0.1.0`):

- `autohotfix-V-system.qcow2` and `autohotfix-V-data.qcow2`: the two disks, for Proxmox and
  other QEMU hosts.
- `autohotfix-V.ova`: the same two disks packed for VMware and VirtualBox.
- `manifest.json`: what is in the release.
- `THIRD-PARTY.txt`: every Alpine package in the image with its version and license, and where
  Alpine's sources for them are (the aports tree and the distfiles mirror).
- `SHA256SUMS` and `SHA256SUMS.sig`: the checksums and the release signature.

You need either the two qcow2 files or the OVA, not both.

### Verify the download

Save this line as a file named `allowed_signers` (the release key; it is also published on
autohotfix.com):

```
release@autohotfix.com namespaces="autohotfix-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAmwIS98+mdJKO3dlxtHebbq4WRNCslOq8sZE0j+eQno
```

Then, in the directory with the downloads, check the signature first and the checksums second:

```sh
ssh-keygen -Y verify -f allowed_signers -I release@autohotfix.com -n autohotfix-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c SHA256SUMS
```

The first must say `Good "autohotfix-release" signature`. The second must print `OK` for every
file you downloaded (it reports the files you did not download as missing; use `--ignore-missing`
when you took only the qcow2 files or only the OVA). Do not use a file that fails either check.

### Proxmox

1. Create a VM: BIOS is SeaBIOS (the default), 2 cores, 2048 MB, network model virtio, SCSI
   controller virtio-scsi. Add no disk. Note its id (`100` below).
2. Import the system disk, then the data disk (`<storage>` is a storage with disk images):

   ```sh
   qm importdisk 100 autohotfix-V-system.qcow2 <storage>
   qm importdisk 100 autohotfix-V-data.qcow2 <storage>
   ```

3. In the VM's Hardware tab, attach the system disk as `scsi0` and the data disk as `scsi1`.
   In Options, set the boot order to `scsi0` only.
4. Optional: add a serial port (`serial0` socket) so `qm terminal 100` shows the console, and
   turn on the QEMU guest agent option (the agent starts only when the VM has that channel).
5. Start the VM and open its console.

### VMware and VirtualBox

Import `autohotfix-V.ova` (VMware: File, Deploy OVF template; VirtualBox: File, Import
Appliance). It is OVF 1.0 with 2 vCPU, 2048 MB, one E1000 network card, BIOS firmware and two
disks on one SATA (AHCI) controller, the system disk first and the data disk second. Check that
both disks are there and in that order, and that the network card is on the network you want
(bridged, or the VMware equivalent), then start the VM.

### First boot and the console

The VM console is the only screen the appliance has. After the first start it prepares the data
disk, then shows:

```
autohotfix 0.1.0 - appliance

Open in a browser:   https://192.0.2.50/
Certificate SHA-256: <the certificate fingerprint>
Claim code:          ABCD-1234   (one use; gone once claimed)

Network: DHCP (eth0)  192.0.2.50
Jobs: not run yet
OS updates: not run yet

[N] network settings    [R] reset admin password    [P] power off
```

If it says it is setting up the data disk, wait: the claim code appears when it is ready.
Any line that starts with a notice (a failed job, an unreadable status file) says what to look at.

### The certificate warning

The appliance makes its own certificate, so your browser warns that the connection is not
trusted. That is expected. Before you continue, compare the browser's certificate SHA-256
fingerprint (the certificate details of the warning page) with the `Certificate SHA-256:` line on
the console. If they match, you are talking to your appliance; continue. If they differ, stop:
something is between you and it.

### Claiming the appliance

Open the address from the console. The first page asks for the claim code and for the new admin
password, typed twice (at least 12 characters). Type the code as the console shows it: case and
spaces do not matter, and `O` is read as `0` and `I` or `L` as `1`. The code works once; when the
claim succeeds the code disappears from the console, the password is set, and the browser lands on
Setup, where you begin onboarding (see below). Until it is claimed, anyone who can see the
console can claim it, so claim right after the first boot.

### A static address

By default the appliance takes an address from DHCP. To fix one, press `N` on the console, choose
`S` (static IPv4) and answer the three prompts: address with prefix (for example `192.0.2.50/24`),
gateway and DNS. `D` goes back to DHCP.

The appliance re-issues its certificate by itself for the new address and reloads its web
server: the console says `Network applied; new certificate issued` and shows the new address and
the NEW certificate fingerprint. The certificate changed, so compare the fingerprint in the browser
with the console again. A restart is needed only if the console says
`Network saved; setup finishes after a restart ([P], then start the VM).`

**Fix the address before you import hosts.** Each imported host accepts the appliance's key only
from the address the appliance had at import (the `from="..."` part of its authorized_keys line,
below). If the appliance's address changes after an import, those hosts refuse it and nothing runs
on them. So choose the address first: a static address here, or a DHCP reservation for the VM's
MAC address on your DHCP server. If the address does change, see
[When the appliance's address changed](#when-the-appliances-address-changed).

### Forgot the password

Press `R` on the console and confirm. This logs everyone out and makes a new claim code; claim
again and choose a new password. Your data, hosts and history are kept. If the reset does not
finish within 10 seconds the console stops it and says `reset failed: claim reset did not
finish`; press `R` again.

### Upgrading

Your data lives on the data disk, which has the label `ahf-data`. To upgrade, power off the
appliance (`P`) and **copy or snapshot the data disk first** (see
[Back up the data disk](#back-up-the-data-disk)): the new release may update the database on it
when it adopts it, and the old release cannot read it afterwards. Then make a new VM from the new
release's system disk, and attach your old data disk to it instead of the new blank one. On first
boot the appliance adopts the data disk: same password, same hosts. A disk with another label is
treated as foreign and left untouched; the console says why it did not use it.

To go back, power off the new VM and start the old VM with the copy (or the snapshot) of the data
disk you took before the upgrade. Never start the old VM on the disk the new one adopted. Keep the
old VM and the copy until the new one has shown a good run.

The new VM usually has a new MAC address, so with DHCP it usually gets a new address, and the
appliance then makes a new certificate with a new fingerprint. Read the address and the
`Certificate SHA-256:` line on the new VM's console and compare the fingerprint in the browser
again, as on the first boot. To keep the old address, give the new VM the old VM's MAC address
(only once the old VM is off), keep the DHCP reservation pointing at that MAC, or set the same
static address (`N`, then `S`). Keep the address: every imported host accepts the appliance's key
only from the old address, so with a new address they all refuse it until you re-key them.

#### When the appliance's address changed

The appliance notices when none of its current addresses is the one an imported host's key line
allows:

- the board's Home page shows a banner naming those hosts (by id) and how to recover;
- the console shows one line, `! address changed; re-key on board Setup: <host ids>`, after the
  notify job's next run (`! cannot tell whether imported hosts accept this key` when the job could
  not tell);
- the notify job raises a high alert `autohotfix: address changed, key refused by <host id>` per
  host, repeated like any open alert (once per 23 hours) until it is fixed.

The best fix is to give the appliance its old address back. Otherwise, on Setup under
**Host access**, either re-key each host (the board logs in once with the login you give it,
like an import, see [Importing hosts from the board](#importing-hosts-from-the-board)), or put the
line shown there for the host into its `authorized_keys` by hand, in place of the line commented
`autohotfix-<id>`.

A host that reaches the appliance through NAT sees, and its line allows, the NAT address, which is
never one of the appliance's own. The import and the re-key record both addresses, so such a host
is shown on Setup as `through NAT: not checked` and is never named in the banner, the console line
or the alert: the appliance cannot see the address the host sees. If the NAT address changes, the
host's runs fail (did not run); re-key it then. A host imported before this was recorded is
checked the plain way until it is re-keyed once.

### Back up the data disk

Everything the appliance knows is on the data disk (`ahf-data`): the config and its history, the
state database, the board password hash, the SSH private key it logs in to every imported host
with, the hypervisor tokens and the alert channels' secrets. The system disk holds nothing you
need: a new one comes with every release.

- Back it up the way your hypervisor backs up any disk: a snapshot or a backup job of the VM, or a
  copy of the disk with the VM powered off (`P`). A copy taken while the appliance runs may catch
  the database mid-write.
- **Treat every copy as a secret.** Whoever has the disk can log in to every imported host as its
  configured user (with root or `sudo` rights) and read the tokens. Keep copies where you keep
  your other root credentials, encrypted when they leave the hypervisor.
- To restore, attach the copy as the data disk of a VM made from the same release's system disk
  (or a newer one: see [Upgrading](#upgrading)) and boot it: it is adopted like any data disk. Runs
  made after the copy are not in it; the hosts are as those runs left them. A restored VM may
  get a new MAC address and so a new address, and then every imported host refuses its key: keep
  the address as [Upgrading](#upgrading) says (the old MAC, the DHCP reservation or the same
  static address), or re-key the hosts on the board (see
  [When the appliance's address changed](#when-the-appliances-address-changed)).

### Remove autohotfix from a host

The board cannot remove a host yet. To stop autohotfix reaching a host, do it on the host:

1. Remove the line commented `autohotfix-<id>` from `~<user>/.ssh/authorized_keys` of the
   host's configured user (Setup shows the id per host). From then on the appliance cannot log
   in, and every run of that host ends `did not run`.
2. On the board's Setup page, use **Forget host key** for its address, so a new machine that
   later gets the address is not trusted with the old key.
3. If you are retiring the whole appliance, do step 1 on every imported host, revoke the
   hypervisor API tokens in the hypervisor, and delete the data disk and every copy of it.

The host's packages stay as the last run left them; autohotfix leaves nothing else on a host.

### Rotate credentials

- **Board password:** console `R` (see [Forgot the password](#forgot-the-password)), then claim
  again with a new one. The board has no change-password form yet.
- **An alert channel's secret:** on Setup, submit the alert channel form for the configured
  channel with its settings unchanged and only the new secret. It is used from the next send; no
  approval is needed.
- **An imported host's SSH key:** not possible on the appliance yet. Re-key keeps the same key,
  and the host cannot be imported again while it is in the config, which the board cannot remove
  it from.
- **A Proxmox API token:** not possible on the appliance yet (the connection form refuses an id
  that is already configured).

If the data disk or a copy of it may have been exposed: reset the password, rotate the alert
secrets, and in the meantime remove the hosts' lines (above) and revoke the hypervisor tokens in
the hypervisor, since the last two cannot be replaced from the board yet.

### What the appliance never does

- It has no shell on the console and no SSH server: there is no way in except the browser.
- It has no phone-home: no telemetry, no update check against our servers. Its outbound
  connections go to the following. The board's About page lists the registries, OSV (while it
  is on) and the alert channels' host names; it does not list the hosts, hypervisors, the
  Alpine mirror or NTP:
  - the hosts you import (SSH) and the hypervisors you add (their APIs);
  - the alert channels you configure (each channel's own server);
  - `https://pypi.org` and `https://registry.npmjs.org`, built in: each run asks them about the
    packages it checks for updates (package names and versions in the request URL; no host name
    or address of yours). They cannot be turned off or replaced;
  - `https://api.osv.dev` (the vulnerability database, see [Vulnerabilities](#vulnerabilities)):
    the name and installed version of every package of every tree. It is on by default; turn it
    off with `"global": {"cve": {"enabled": false}}`, or point `osv_url` at your own mirror;
  - two that come preconfigured with Alpine: the Alpine package mirror (`dl-cdn.alpinelinux.org`,
    in `/etc/apk/repositories`), which the nightly patch fetches signed packages from, and the
    public NTP pool (`pool.ntp.org`, chrony's default), which keeps the clock right.

  It also asks the DHCP server for an address and the DNS servers it is given for names.
- It does not reboot itself. A restart happens only when you press `P` and start the VM.

### The bootloader limit

The boot menu is hidden (1 second) and password-protected, which stops a person at the console
from editing the kernel command line. It cannot stop someone with access to the hypervisor: a
person who can edit the VM's settings or attach a disk can always boot something else. Guard
access to the hypervisor and to the data disk as you would any server's console.

### What the appliance runs by itself

The appliance's cron runs these jobs (times are the appliance's clock, UTC). Each one does
nothing until onboarding has given it work (no config yet), and the console's `Jobs:` line shows
the last result:

- every 5 minutes: `sample` (watch-mode samples of every host in the config, see
  [Observe](#observe));
- every 15 minutes: `notify`, which sends the open alerts to the alert channels you configure;
- every 15 minutes, at :07, :22, :37 and :52: `run`, which applies the updates the config allows
  (approved hosts, and hosts whose `low_risk_during_watch` you turned on, see
  [Watch mode](#watch-mode)). An imported host that is not signed off gets nothing;
- at 03:40: the nightly patch of the appliance's own operating system (below).

### Reboot needed and the nightly patch

At 03:40 on the appliance's clock, which is UTC (the image sets no timezone), the appliance patches its own operating system (Alpine packages), restarts
the services that need it and verifies they work. The console's `OS updates:` line shows the last
result. When a new kernel is installed, the console shows `reboot needed for a kernel update`;
press `P` and start the VM when it suits you.

The patch never interrupts a `run` job: it waits up to 30 minutes for the run to finish, and if
the run is still going it does not patch that night (`OS updates: did not run`, `engine pass
running`). From the second such night in a row the console adds
`! OS update blocked <n> nights in a row: an engine pass held the lock`: look at the `Jobs:` line
for a run that never ends.

## Onboarding: discover, import, inventory, proposals

A host reaches the config in four steps. Only `import` logs in with a person's credential,
and nothing is patched on a host until a person approves it, unless a person turns on its
`low_risk_during_watch` (off by default, see [Watch mode](#watch-mode)): then the changes that need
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
   [Discover and inventory from the board](#discover-and-inventory-from-the-board).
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
   [Discover and inventory from the board](#discover-and-inventory-from-the-board).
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
  token secret by hand in `D/proxmox-<id>.token` (see [`--secrets-dir`](#--secrets-dir)).
- The proposal records the config version it was checked against: once any other version is
  written, `approve` refuses it (exit 5), so add it again.

A hand-written version still loads: copy the newest `C/v<N>.json` with `umask 077 && cp -n`,
set `"version"` to N+1, `"approved_by"` and `"approved_at"`, and edit the copy.
[`docs/examples/config-next-version.json`](docs/examples/config-next-version.json) is a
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

## Observe

Observation watches each host's own load and traffic, without changing it, so that deploy and
reboot windows can be chosen from real quiet hours (decision 0056). Only counts are kept,
folded into hourly aggregates at once: no log text, client address, user name, URL or command
is stored, logged or printed.

```sh
autohotfix observe sample --state S --config-dir C --keys-dir K --known-hosts F
autohotfix observe start  --state S --config-dir C --host h_1a2b3c4d --hours 48 --by alice
autohotfix observe status --state S --config-dir C [--host h_1a2b3c4d] [--json]
autohotfix observe propose --state S --config-dir C [--host h_1a2b3c4d]
```

`start` and `propose` can also be run from the board's Observation page: see
[Starting and proposing from the board](#starting-and-proposing-from-the-board).

- **`sample`** reads every host in the live config once, approved or not: load per core,
  established connections per listening port, logged-in sessions, new access-log lines (the
  files `/var/log/apache2/*access*.log` and `/var/log/nginx/*access*.log`), and timer and cron
  job starts. At most 8 hosts at once; every remote call has a 20 s timeout. `--key F` works
  in place of `--keys-dir`. It prints one line per host:
  - `sampled` (with `missing: …` naming any section that could not be read; the rest folds);
  - `skipped` for a paused or held host, or one already sampled in this 5-minute slot;
  - `did_not_run` for a host that cannot be reached: nothing is folded, and the first such
    failure after a good sample writes an `observe_failed` ledger row (the first good sample
    after it writes `observe_recovered`).

  It exits 0 when every host was sampled or skipped, and 2 when any host did not run. The
  first sample of a host, or one more than 15 minutes after the previous, counts no requests
  or job starts (there is no interval to count over); neither does the first good read after
  an access-log read failed. Two overlapping runs never count a host twice: the later one
  skips it ("another pass recorded this host"). Hourly rows older than 35 days are deleted.
- **`start`** begins a host's observation period now, for `--hours` (1–720, default 48). A
  host never started gets a 48 h period from its first sample. Sampling goes on after the
  period ends.
- **`status`** shows per host the period start and end, samples got and expected (the
  5-minute slots elapsed in the period so far), coverage %, the last sample, the last error,
  `complete: yes|no` (the period has ended) and the last refused window proposal.
- **`propose`** turns a finished period into a window proposal per host (decision 0057), for a
  person to approve like any config proposal. The host's hourly rows since the period start go
  into 24 hour-of-day buckets by local time (the host's `windows.tz`); a bucket with under 12
  samples, no good sample of a section or no counted request is never trusted, and a refusal names
  each such bucket with its reason (`04 no good conns sample`). Each covered bucket is scored 0-5
  (requests, established
  connections, load per core, sessions and job seconds, each against the busiest bucket). The
  quietest block of 5 consecutive covered buckets (wrapping midnight; ties go to the earliest
  start) gives the deploy window, its middle 4 hours with a 30-minute margin each end, and the
  quietest of its buckets 1-3 gives a 90-minute reboot window inside it. Refused, with the
  reason printed and shown by `status`: the period has not ended, the host was never observed,
  or no block of 5 covered buckets exists. A value equal to the config is not proposed (and
  supersedes an open `observe` proposal); the proposal records the config version it was made
  against, and `proposals approve` refuses it (exit 5) once the config has moved on: run
  `propose` again. One line per host; exit 0 when every host was proposed or equal, 2 otherwise.

**Lab coverage.** `tests/lab/test_observe_lab.py` (opt-in, on a real LXC container after
`init`, `discover`, a password import, `inventory` and approving its proposals) takes three
`sample` passes over real ssh with an injected clock 5 minutes apart: every section folds with
nothing missing, no stored observe row or ledger payload holds the host's address, hostname or
a user name, and sampling leaves the access logs' sizes and mtimes as they were. Request
counting is exercised on a real host only when it runs nginx or Apache; the lab container runs
neither, so there it is reported as skipped and the requests section must be an honest zero
(unit tests cover the counting).

The appliance image runs `sample` every 5 minutes by itself; the console's `Jobs:` line shows the last result. On a machine you set up yourself, run it every 5 minutes from cron:

```cron
*/5 * * * * autohotfix observe sample --state S --config-dir C --keys-dir K --known-hosts F
```

### Starting and proposing from the board

The Observation page runs `observe start` and `observe propose` (decision 0076). They are
ordinary board actions: present whenever a config version exists, with no extra `board serve`
flag, and each needs who and why.

- **Start observing.** Each host has a form with an hours box (1 to 720, default 48). Only a
  whole number is accepted: `48.0`, ` 48`, `1e2`, `0` or `721` is a bad request (HTTP 400 naming
  `hours`), and a host not in the config is one naming `host`. For a host already being observed
  the form is titled "restart observation (the current period is discarded)": as with the CLI,
  a restart begins a new period now. The message is `observation of <host> started for <h> h`.
- **Propose windows.** A host whose period has ended has a "Propose windows" button; it runs
  `observe propose --host` for that host. "Propose for all finished" at the top runs it for every
  host whose period has ended, in config order, and never for an unfinished one; with none
  finished it says "no finished observation period" and writes nothing. The message has one part
  per host: `propose: <host> proposed (#<id>)`, `propose: <host> equal` or
  `propose: <host> refused: <why>`. Approve a proposal on the Proposals page.
- **Rows.** The CLI's own rows (`observe_started`, the proposal) are written as by the CLI, then
  one `board_observe_start` or `board_observe_propose` row with `by`, `reason` and
  `"via": "board"`.

`sample` stays a timer or cron job; the board does not take samples.

## Watch mode

A host that is imported but not yet signed off (`approved: false`) is **under watch** while its
`low_risk_during_watch` is `true` (the default is `false`). `run` plans it like an approved host and then
keeps only the changes that need no pickup (decision 0058):

- **pip/npm**: only in a tree that is enabled, has no `units` in the config, and that the
  host's newest inventory (at most 7 days old, with its trees and services sections read)
  lists with no importing unit. Run `autohotfix inventory` first, or use the board's Setup page.
- **apt**: only the any-hour batch (packages classed `auto`: no unit shipped, not a risky
  class, a rollback copy kept, not reboot work, not pulled into a change set).
- **never**: risky apt, stale-library restarts, reboot work and reboots.

Every other row of the host shows as `watch`, with why `waits for sign-off: <reason> (decision
0058)`, in `run` output and in `explain`. A `watch` row is never did_not_run. Pause, hold, the
kill switch, the breaker, needs-human, release age and the fair queue apply as on any host. A
host with `approved: false` and `low_risk_during_watch: false` is skipped. Approving the host
ends the watch.

- An imported or otherwise unapproved host defaults to `low_risk_during_watch: false`, so it is
  skipped and nothing is patched on it until sign-off. To let its low-risk changes apply before
  sign-off, set it to true: `proposals add --path 'hosts[<id>].low_risk_during_watch' --value
  true`, then approve (or press Turn on on the host's board page, then approve the proposal).
  (Development configs written before this default changed may still say `true`; a config
  that sets the value keeps it.)
- An any-hour apt upgrade of a library can leave a running service on the old, deleted copy.
  That service then shows as `watch` (stale-library restart) and is restarted only after
  sign-off.
- A container with no `hypervisor` block is recognised by `systemd-detect-virt --container`:
  its reboot row is `watch` under watch, and `needs_you` (no safety net) once approved.

**Lab coverage.** The same lab test then runs the unsigned container once: the unitless pip
tree's update and the any-hour apt batch apply; the unit trees, the package shipping a unit and
the stale-library restart are `watch`; no unit's `ActiveEnterTimestamp` and neither the boot id
nor PID 1's start time change.

## pip: PyPI only

autohotfix judges a pip update by its facts on pypi.org (age, yanked, exists), so it installs
from pypi.org and nothing else, and only replaces copies that came from PyPI (decision 0002,
amended 2026-12-05):

- A package is replaced only when the installed copy is PyPI's own build of its version: its
  `METADATA` file must match the digest PyPI publishes for that release. A private package
  (from any index or command), a local build, an old `.egg-info` install, or a version PyPI
  does not have is refused (`provenance: ...`), so a same-name release on PyPI never
  replaces it. Update those
  yourself.
- A tree whose pip config (any `pip.conf` the owner's pip reads) or `requirements.txt` names
  another index, a `find-links` source, `--no-index`, an editable install, a direct URL or a
  local path is refused early (`source: ...`).
- The dry run, the install and a rollback ignore every pip config file and `PIP_*` variable
  and use `https://pypi.org/simple/` only. Proxy, certificate and trusted-host settings in
  pip config are not used either: a host that reaches PyPI only through one ends did-not-run.
- Every package to install must be a wheel on `files.pythonhosted.org` whose sha256 PyPI
  publishes for that release, or the row is refused (`artifact: ...`). pip then installs it
  with `--require-hashes` from a short-lived `.autohotfix-hashes-<tag>.txt` in the tree, so no
  other file can be installed. `pip freeze` still prints `name==version`.

## Configuration: apt

apt is **on** for every host unless its config says `"apt": {"enabled": false}`.
Upgrades that restart nothing apply at any hour. Risky ones (a package that ships or
restarts a service, or anything apt must upgrade together with one) apply only inside
the host's deploy window, and only with `hypervisor.pre_risky: "none"`; otherwise they
wait for a person. apt plans at most every 3 hours per host (index refresh, simulate,
apply), and also once each time a deploy window opens, so a short window still gets a
plan; the check for services running deleted libraries runs every hour.

Per host, the `apt` block (set it with `proposals add --path 'hosts[<id>].apt.exclude'`, or
`.apt.enabled` / `.apt.origins_off`, then approve):

```json
"apt": {"enabled": true, "exclude": ["examplepkg*"], "origins_off": ["examplevendor"]}
```

- `origins_off` lists apt **Origins or Labels**: the `o=` or `l=` value of a package
  file in `apt-cache policy`. An upgrade offered by a file whose Origin or Label is
  listed is never applied. An upgrade whose Origin and Label cannot be read is never
  applied automatically either.

## Safety nets: snapshots and backups

A risky apt change, every reboot and every container restart first take the host's
safety net, named by `hypervisor.pre_risky`:

- `"snapshot"`: a hypervisor snapshot named `autohotfix-<YYYYMMDD-HHMM>-<h8>`;
- `"backup"`: a Proxmox backup to the guest's `backup_storage` (Proxmox only);
- `"none"`, set explicitly: no net. A host with no `hypervisor` block waits for a person.

Before it takes, prunes or reverts anything, autohotfix proves it is acting on the right
guest: the hypervisor must find the configured guest id (on Proxmox also the configured
`node` and `guest_type`), and one of its MAC addresses must equal one the host reports.
Space is checked when the change is planned and again right before the take: a snapshot
needs at least 2 GiB or 10% of the guest's disks free on each storage, a backup the sum of
its disks. A take that fails or times out sends nothing to the host.

**Retention and prune.** After each host's changes, a net is deleted once its change passed
with every check and is older than `global.snapshot_retention_h` (default 24), or at once
when it is incomplete. An incomplete net that is not found may still be being created by
its take: it is retried, and only counted as gone once the take's own time limit plus
15 minutes has passed. When a host's last backup net was incomplete and was never found on
its storage (its notes did not come back), no further backups are taken on that host until
a person checks the storage and runs `autohotfix needs-human ack` for that change. A net is
kept while its change needs a person, its rollback failed,
the host is held, or no result was recorded; each kept net is listed with its revert
command. autohotfix's own apt rollback copies older than the retention period (counted
from when they were downloaded) are deleted on hosts with no open hold, nothing waiting for
a person and no reboot pending this run.

**Revert** is only ever run by a person, never by `run`:

```sh
autohotfix revert show  --state S --config-dir C --host web1 \
  --snapshot autohotfix-20261124-0300-1a2b3c4d
autohotfix revert apply --state S --config-dir C --host web1 \
  --snapshot autohotfix-20261124-0300-1a2b3c4d \
  --confirm autohotfix-20261124-0300-1a2b3c4d --by alice --reason "kernel broke the app" \
  --secrets-dir D --known-hosts F --keys-dir K
```

Everything written on the guest since the snapshot is lost. The host is left held:
verify it, then `autohotfix hold release`. Proxmox backups are restored by hand in Proxmox.

### Hypervisor kinds

Connections are listed in the top-level `hypervisors` list; a host names its guest in
`host.hypervisor`.

```json
"hypervisors": [
  {"id": "lab", "kind": "proxmox", "url": "https://pve1.example:8006",
   "token_id": "autohotfix@pve!nets", "tls_fingerprint": "<64 hex digits>"}
],
"hosts": [{"id": "web1", "...": "...",
  "hypervisor": {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1",
                 "guest_type": "qemu", "pre_risky": "snapshot"}}]
```

- **Proxmox VE** (`proxmox`): snapshots, backups and container restarts over the API, with
  the server certificate pinned by its SHA-256 fingerprint. Besides its fakes it has an
  opt-in lab suite (`tests/lab`, skipped unless configured). Verified on a real Proxmox
  node: a snapshot and its prune; a backup to a directory storage, found by its notes, and
  its prune; `revert apply`; an LXC container restart; a VM kernel reboot (`reboot_host`).
  **Not** verified on a real node: backups to Proxmox Backup Server, and the GRUB fallback
  after a failed verify (unit tests only).
- **VMware ESXi / vCenter** (`vmware`, guest `vm` = the VM's `instanceUuid`):
  **experimental: tested against fakes only; there is no VMware lab.** Snapshots only.
- **Hyper-V** (`hyperv`, guest `vm` = the VM's `VMId`, reached over OpenSSH with PowerShell):
  **experimental: tested against fakes only; there is no Hyper-V lab.** Checkpoints only.

Least-privilege accounts:

- Proxmox: an API token whose role has `VM.Audit`, `VM.Snapshot`, `VM.Snapshot.Rollback`,
  `VM.Backup` and `VM.PowerMgmt` on the managed guests, and `Datastore.Audit` and
  `Datastore.AllocateSpace` on the named storages only (for example `local-zfs`, `pbs1`),
  plus `Sys.Audit`.
- VMware: a role with the snapshot create, remove and revert privileges and the virtual
  machine power privileges, on the managed VMs only, plus read-only access.
- Hyper-V: a local user in the "Hyper-V Administrators" group, allowed to log in over
  OpenSSH with a key; its host key must already be in the run's `--known-hosts` file.

### `--secrets-dir`

`run`, `reboot` and `revert apply` read the hypervisor credentials from files in the
directory given by `--secrets-dir`, one per connection, named after its kind and id:

```text
D/proxmox-lab.token      the API token secret
D/vmware-esx.password    the user's password
D/hyperv-hv.key          the SSH private key
```

Each must be a regular file (not a symlink), mode `0600`, owned by the user that runs
autohotfix; anything else is refused and the file is named, never its contents. Secrets
never appear in the config, the ledger, command lines, logs or output. Without
`--secrets-dir`, changes that need a net wait for a person.

## Reboots

A host gets ONE reboot row (tree and name `reboot`) when any of these is true: apt has
packages that need a reboot (kernel, firmware, microcode, dkms), `/var/run/reboot-required`
exists, the running kernel is not the newest installed, or a core service or pid 1 holds a
deleted library.

- A **Proxmox node** is never rebooted: the row says to migrate or shut down its guests and
  gives the exact commands. A **Proxmox container** (`guest_type: "lxc"`) is restarted
  through the API instead of rebooted; kernel packages inside a container are refused.
- `host.reboot`: `"never"` refuses; `"ask"` waits for a person to run
  `autohotfix reboot` (or press Reboot now on the host's board page); `"allowed"` reboots
  automatically, only inside the host's reboot window (`windows.reboot`).
- **Groups.** After every host pass, `run` picks ONE reboot group (`host.reboot_group`,
  else the host itself): the one whose reboot row has waited longest, a row waiting 72 h or
  more first. Up to `global.reboot_parallel` hosts of it (default 1) reboot one after
  another, each verified before the next starts. A failure stops the group; the other
  groups wait for a later run. A host whose change failed or was held earlier in the same
  run is skipped, and a group with a member that is held or waits for a person does not
  reboot this run. Each host's turn reads the kill switch, the breaker, its holds and its
  reboot window again (a window that closed meanwhile waits for its next opening), and a
  host that was rebooted since it was planned is not rebooted again: a VM is seen by its
  boot id or the ledger, a container only by a restart the ledger recorded (a container
  shares its node's boot id, so a restart by hand is not seen). A host's turn also waits
  while another member of its group is held or is being rebooted (also by `autohotfix
  reboot`). Before installing anything the reboot checks that every package's rollback
  copy is still on the host.
- **The reboot.** The safety net; the pending reboot packages installed at their exact
  versions (a failed install is rolled back and nothing reboots); `systemctl reboot`; up
  to 900 s for the host to come back with a new boot id; then a check that the expected
  kernel runs, `reboot-required` is gone, every service that was running runs again with
  its ports and health checks, and no core service runs on deleted libraries.
- **Fallback.** When a new kernel booted and that check fails, the previous kernel is
  booted once through GRUB (`grub-reboot`) and checked again; the result is failed either
  way and a person is asked. When a new kernel will boot and GRUB cannot boot the previous
  one once, the reboot is not started: reboot that host by hand. A host that does not come
  back within 900 s is held with its net kept, and the row names the revert command.
- autohotfix never reboots or restarts the machine it runs on: a target with the same
  `/etc/machine-id` must be rebooted by hand. The appliance must see its host's real
  `/etc/machine-id` (in a container, the host's file mounted read-only); when it cannot
  read one, no reboot or container restart runs at all.
- A reboot planned while apt only waits for its 3-hour cadence does not install packages
  that apt has not yet planned, so a second reboot may follow once apt has planned them.

A person can run the reboot now:

```sh
autohotfix reboot --config-dir C --state S --keys-dir K --known-hosts F --secrets-dir D \
  --host web1 --by alice --reason "kernel security fix"
```

`run`, `lane`, `reboot` and `revert apply` take either `--key F` (one key for every host)
or `--keys-dir K`, where each host's key is `K/host-<id>.key` (the keys `import` makes). A
host with no key file there is did-not-run.

It runs the same checks for that one host, outside of the group queue (but not while
another member of its group is held or being rebooted), and also works for hosts
with `reboot: "ask"` (`"never"` is refused). Outside the reboot window it refuses unless
`--outside-window` is given; who, why and `--outside-window` are recorded with the change.
Exit 0 when the reboot passed every check, 1 when it failed after it started, 2 when
nothing was sent.

## Alerts

`autohotfix notify send` tells a person when something needs them: a needs-human result,
a hold, the breaker, the kill switch, a host that cannot be reached, runs that stopped, or
an alert source that cannot be read. An OSV (vulnerability database) outage is ONE alert,
`vulnerability_lookup` (default priority): it opens when either of the two newest run
summaries has a row whose why starts `vulnerability lookup failed`, clears when the newest two
have none, and is not repeated per host (`did_not_run/<host>` ignores those rows; a tree that
could not be read keeps its host alert). Alerts are derived from the ledger on every pass;
only what a channel accepted is recorded.

Upgrading during an OSV outage: on the first notify pass after the upgrade, each
`did_not_run/<host>` alert that was open only because of `vulnerability lookup failed` rows
sends RECOVERED once (those rows no longer count for the host), and a single
`vulnerability_lookup` alert opens in their place. Nothing else changes.

Channels live in `global.notify`; the name is the channel's identity (a renamed channel is
a new one and gets the open alerts again, a removed one gets nothing more):

```json
"global": {
  "notify": [
    {"name": "ops-ntfy", "kind": "ntfy", "url": "https://ntfy.example/", "topic": "alerts",
     "auth": true},
    {"name": "ops-hook", "kind": "webhook", "url": "https://hooks.example/in"},
    {"name": "ops-mail", "kind": "email", "smtp_host": "mail.example", "port": 587,
     "tls": "starttls", "user": "autohotfix", "from": "autohotfix@mail.example",
     "to": ["ops@mail.example"]}
  ]
}
```

- `auth: true` (ntfy, webhook) needs an `https` url and sends the token as a Bearer header;
  an email `user` logs in over `tls` or `starttls` (never `none`). The token or password is
  the file `<secrets_dir>/notify-<name>.secret` (mode `0600`, read at send time, never in
  the config, the ledger or the output). Without `--secrets-dir`, a send on such a channel
  fails with a reason naming the needed `notify-<name>.secret` file and saying that no
  secrets directory was given, and is tried again next pass. Channel names are unique
  ignoring case, since they name the secret file.
- `tls_fingerprint` (ntfy, webhook) pins the server certificate instead of the CA check; it
  needs an `https` url.
- An ntfy `url` is the server's base URL: the message is JSON-published by a POST to it with
  the topic in the body (a url with a path, such as a proxy prefix, is posted to that path).
- A redirect is never followed. An email counts as accepted only when EVERY recipient
  accepted it: a partial refusal is a failure and the message is sent again next pass, so
  the recipients that accepted it get it again.

Run `notify send` every 15 minutes, on its own schedule, separate from `run`:

```sh
autohotfix notify send --config-dir C --state S --secrets-dir D
```

An open alert is sent once, then again at most every 23 h while it stays open; when it
clears, each channel that got it receives `<title>: RECOVERED`. An alert that opens and
clears between two passes sends nothing. An alert whose source cannot be read on a pass is
not cleared: that pass sends `cannot read alert source` instead, and no RECOVERED for any
alert of that source until it is read again (a hold reported inside an open needs-human
alert is not cleared either). A send the channel accepted but that could not be recorded
is reported failed and sent again next pass. An alert that can never be delivered fails
on every pass (exit 1) and keeps taking one of that channel's 20 slots.
An email that some recipients refused counts as sent to the ones that took it: that pass
lists it under `failed` with the refused addresses (exit 1) and `notify status` shows them,
but the others get the alert again only at the 23 h repeat, not every pass.
At most 20 sends per channel per pass; the rest are `deferred` and go out on the next
pass. One pass runs at a time: a pass that finds
another running does not wait and is did-not-run.

Stdout is one JSON object:

```json
{"deferred": [],
 "failed": [{"channel": "ops-hook", "event": "alert", "key": "kill_switch", "why": "http 503"}],
 "outcome": "failed", "reason": "1 of 2 sends failed",
 "sent": [{"channel": "ops-ntfy", "event": "alert", "key": "kill_switch",
           "title": "autohotfix: kill switch set"}]}
```

Exit 0 when every due send was accepted (or nothing was due, or no channel is configured:
reason "no channels configured: nothing alerts"), 1 when any send failed, 2 when the pass
did not run (a state DB not paired with the config dir, a config that does not load, the
notify lock busy).

`autohotfix notify test --config-dir C --state S --secrets-dir D --channel ops-ntfy` sends
one test message and records it (exit 0 accepted, 1 not, 2 for an unknown channel). On the
appliance, add channels, their secrets and the test from the board's Setup page (see
[Finishing onboarding from the board](#finishing-onboarding-from-the-board)).
`autohotfix notify status --config-dir C --state S` is read-only: the open alerts with
their `since`, and per channel the last accepted send per alert.

## Vulnerabilities

Each `run` checks every installed package of every enabled pip and npm tree against
[OSV](https://osv.dev) (decision 0064): for pip every distribution in the tree's venv, for
npm every entry of the lock, nested ones included.

**What is sent.** Only the ecosystem (`PyPI` or `npm`), the package name and the version,
to `global.cve.osv_url` (default `https://api.osv.dev`, https only): `POST /v1/querybatch`,
then `GET /v1/vulns/<id>` once per id per run. No host id, address, path or tree name is
sent. To turn it off:

```json
"global": {"cve": {"enabled": false}}
```

Then nothing is sent and no row mentions vulnerabilities. `osv_url` points it at a mirror.

**What the rows mean** (decision 0065). Every row of a vulnerable package carries `vulns`,
each an OSV id followed by its CVE alias when there is one, for example
`GHSA-aaaa-bbbb-cccc (CVE-2099-0001)`, and its `why` names them.

- A package the manifest names keeps its normal row and target. The why ends
  `; fixes <ids>` when the target fixes them, or says what stays open: a fix younger than
  the age floor (with the command below), a fix only in a new major (the `major` row), or
  `no fixed release for <ids>`. A vulnerable package with no other row and no fix is
  `needs_you`.
- A pip package the manifest does not name (a transitive one) with a known fix gets its own
  row, targeting the smallest same-major release at least `min_release_age_h` old that
  fixes it. It is previewed, applied, picked up, verified and rolled back like any other
  row; the manifest is not changed. A fix that is only young is `wait`, one only in a major
  is `major`, no known fix is `needs_you`.
- An npm package that is not direct is never fixed automatically: a `needs_you` row naming
  its lock path and the fixed version, to be fixed by updating the package that requires it.
- When OSV cannot be read (down, an error, an answer of the wrong shape or too large, more
  than 10 pages), the tree gets one row with an empty name, status `did_not_run` and why
  `vulnerability lookup failed: <why> (decision 0004)`, and the run exits 2. It is never
  read as "no vulnerabilities"; the tree's updates are still planned and applied.
  A tree whose packages could not be listed gets the why `vulnerability check could not
  read the tree: <why> (decision 0021)` instead; `vulnerability lookup failed` is used only
  when OSV itself failed.

`autohotfix explain --config-dir C --state S --vulnerable` shows only the last run's rows
with `vulns` (with `--host` / `--name` as usual).

**Installing a young fix by hand** (decision 0066). `run` never waives the age floor. A
`wait` row's why carries the command; a person runs it with who and why:

```sh
autohotfix lane pip --config-dir C --state S --keys-dir K --known-hosts F \
  --host web1 --tree /srv/app --pkg examplecore==2.0.1 \
  --waive-age --by admin --reason "CVE-2099-0001"
```

It waives the age floor for that one run and nothing else: yanked or missing releases,
downgrades, new packages, majors and range holds are still refused. Every ledger row of the
run records `waivers.waive_age: true` with `by` and `reason`. Without `--by` and `--reason`
it is refused before anything runs.

**Known limits in v1.**

- apt packages are not checked.
- An npm tree whose lock has workspace entries (paths outside `node_modules`) cannot be
  read, so its check is `did_not_run` on every run: the lock reader refuses such a lock,
  the tree gets one `did_not_run` row (`inventory failed: … invalid lock path …`), and its
  updates are not planned either.

## Board

A loopback-only web board shows what autohotfix knows: Home (what needs you, what did not run,
what is held, what will apply by itself, how many proposals are open), Setup (what discover found,
what import did, the hypervisors and what each host still needs; the one page that shows this
environment's own addresses, with a one-click mask, `/setup?mask=1`; decision 0072), Hosts and one
host, Observation (each host's observation status, a 24-hour busyness strip and the window preview
from the data so far, with the observe actions of decision 0076), Runs and one run, Proposals, and
About (version, source link and the outbound destinations by host name). It shows no secret, no
host address (Setup excepted) and no channel topic (decisions 0067, 0068), and it can run the
actions below. A why the engine recorded that quotes an address (an ssh error) or a directory (a
missing key) is redacted when the page is built: a host or hypervisor address becomes `<address of
web1>`, and the config, secrets and state locations and the keys directory become `<config-dir>`,
`<secrets-dir>`, `<state-dir>`, `<state>` and `<keys-dir>`.

The redaction compares each configured tree path as written and as resolved on the appliance. The
trees live on remote hosts, so resolving them there finds nothing: in practice the resolved form
only adds anything for the state directory.

**Set the password.** It is at least 12 characters and is never taken from argv:

```
autohotfix board passwd --secrets-dir /etc/autohotfix/secrets          # asks twice
printf '%s\n' "$PASSWORD" | autohotfix board passwd --secrets-dir /etc/autohotfix/secrets --stdin
```

Until it is set, every path answers "set a password" (HTTP 503), except `/static/board.css`, which
is served so that page is styled (0067 r1). The hash (scrypt) is stored in
`board-admin.scrypt` in the secrets directory, mode 0600.

**Serve it on loopback.** The board listens on `127.0.0.1` or `::1` only; any other address is
refused (exit 2) before a socket is made:

```
autohotfix board serve --config-dir /etc/autohotfix --state /var/lib/autohotfix/state.db \
    --secrets-dir /etc/autohotfix/secrets --listen 127.0.0.1 --port 8080
```

A session ends after 30 minutes idle or 12 hours in all, and five wrong passwords in 15 minutes
lock logins for a minute. The request log on stderr holds the method, the path (no query string)
and the status, and nothing else.

**Reach it from a browser.**
- From the LAN over HTTPS, use the nginx front the board sets up itself: see
  [LAN access (HTTPS through nginx)](#lan-access-https-through-nginx). The rest of this list is
  about the loopback port.
- The session cookie is `Secure`. Over plain `http://127.0.0.1:8080` Chrome and Firefox accept it
  (they treat loopback as a secure context); Safari may drop it. Put nginx with TLS in front, or
  use an SSH tunnel (`ssh -L 8080:127.0.0.1:8080 board.example.test`) and browse to the tunnel's
  `127.0.0.1` end.
- Any reverse proxy on the loopback port must send `Host: 127.0.0.1`
  (nginx: `proxy_set_header Host 127.0.0.1;`). The board answers every other Host name with 421,
  which stops a DNS-rebinding page.
- A POST (login, logout, an action) is accepted only when its `Origin` equals the request's own
  origin, and
  the board sees `http://127.0.0.1`. A browser at `https://board.example.test` sends that name as
  its Origin, so the proxy must rewrite exactly that one origin, or every login gets 403:

```
# in the http context, outside any server block
map $http_origin $board_origin {
    "https://board.example.test" "http://127.0.0.1";
    default                      $http_origin;
}
server {
    listen 443 ssl;
    server_name board.example.test;
    ssl_certificate     /etc/autohotfix/tls/fullchain.pem;
    ssl_certificate_key /etc/autohotfix/tls/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host 127.0.0.1;
        proxy_set_header Origin $board_origin;
    }
}
```

  The `map` goes in the `http` context (for example in `conf.d/`), not inside `server`. The
  key is the Origin exactly as the browser sends it: when the site is not on port 443 it
  includes the port (`"https://board.example.test:8443"`), or the rewrite never matches and
  every POST gets 403. Any other Origin still passes through unchanged and is refused.

**Which user.** Run `board serve` as the owner of the state database, with write access to the
state directory. SQLite makes `state.db-wal` and `state.db-shm` there on the first read, even
though the board opens the database read-only; without that access every page answers 503. A
page never writes the database file; only an action does (a ledger row, or a sign-off's
proposal), and nothing else is written to disk except the next config version an approve writes.

Run `board serve` as the same user that runs `run`, `inventory` and `reboot`, with the same
`--secrets-dir`. The board writes a Proxmox token file as its own user (see
[Adding a Proxmox connection from the board](#adding-a-proxmox-connection-from-the-board)), and
the engine accepts that file only when it is owned by the user it runs as. The board refuses to
add a connection when `--secrets-dir` is not a directory (not a symlink) owned by its user with
mode `0700`.

**Actions.** Each page shows, next to the CLI command, a form for the same change (decisions
0069, 0070, 0075, 0076). There are fourteen in the table below. The Setup jobs (import, the
Proxmox connection check and add, discover and inventory) are more, each described in its own
section below:

| Action | Where | Fields |
|---|---|---|
| `pause_set` | Hosts and the host page | host, length: 1 h, 4 h, 24 h or 7 d |
| `pause_release` | Hosts, the host page, Home (Held) | host |
| `hold_release` | Hosts, the host page, Home (Held) | host |
| `needs_human_ack` | Home | host, change tag |
| `kill_set` | Home | none |
| `kill_clear` | Home (Held) | none |
| `breaker_resume` | Home (Held) | none |
| `proposals_approve` | Proposals, the host page | the ticked proposals, the page's config version |
| `proposals_reject` | Proposals, the host page | the ticked proposals |
| `sign_off` | the host page, for a host not approved yet | host |
| `safety_net` | Setup, "Choose a safety net" | host, a storage or none, the inventory time shown |
| `observe_start` | Observation | host, hours: 1 to 720 |
| `observe_propose` | Observation, a host whose period has ended | host |
| `observe_propose_all` | Observation, when any period has ended | none |

- **Who and why are required.** Every form has `by` and `reason`: one non-empty printable line
  of at most 200 characters each. A form without them is refused (HTTP 400, naming the field,
  never echoing it) and writes nothing. They are recorded in the ledger row and shown in the
  Held table; they are never written to a log line.
- **Same rules as the CLI.** An action is the CLI's own function: it refuses what the CLI
  refuses (shortening a pause, a kill switch already set) and writes the same row. A host that
  is not in the config is a bad request (HTTP 400), not a message. The answer is a redirect
  back to the page you were on with a one-shot message: `done: ...`, `refused: ...`, or
  `cannot tell: ...` when the state or a control could not be read.
  Nothing was written, unless the message says the action may have been recorded: then reload
  the page to see.
- **A tag the redactor would change.** A needs-human row whose tag the redactor would change
  shows only the CLI command, with no form.
- **A skipped ack form.** The CLI command shown beside it may carry a redacted tag. Run
  `autohotfix explain --config-dir C --state S --host <id>` to see the real one.
- **A locked database.** A click while the state database is locked waits at most 2 s per lock
  wait and then says "cannot tell: the state database is busy; try again"; nothing is written.
- **An unreadable proposal.** One open proposal row that cannot be read makes every page and the
  three proposal actions (approve, reject, sign-off) answer "cannot tell" until it is fixed:
  without it the board cannot vouch that its text is redacted. The seven control actions (kill
  set/clear, pause set/release, hold release, needs-human ack, breaker resume) still run, and
  their message adds " (the open proposals could not be read)". After the click the board
  redirects to a page that is still 503, so that message shows only once the pages can read the
  proposals again. Until then, confirm the action from the CLI (for example `autohotfix explain`
  or the ledger) rather than clicking again.
- **A close that fails.** If the database fails to close after an action, the outcome stays done
  or refused and " (the state database did not close cleanly)" is added.
- **A reload does not repeat an action.** The POST answers 303, so the browser reloads a page
  with a GET; the message is shown once. A repeated submit is judged again by the CLI's rules.
- **`via` on rows.** A ledger row written by the board carries `"via": "board"` beside the
  CLI's own payload fields; a CLI row has no `via`. `autohotfix pause list` shows the pause
  itself, and the ledger tells you which way it was set.
- **Proposals.** The Proposals page lists every open proposal, oldest first: id, source, host,
  path, the value as one line of JSON cut at 200 characters, the config version it was made
  against, and `ready` or `stale: <what to do>`. A host page lists that host's. An address in an
  imported host's proposal shows as `<address of <id>>`, and a secret-named key as `"<secret>"`.
  Tick one to 50 proposals, fill in who and why, and press Approve or Reject. It is the CLI's
  `proposals approve` and `reject`: `ready` is not a promise, and approve checks every rule again.
  - Approve is refused, writing nothing and leaving the proposals open, when the config moved past
    the page's version (`config is at version <M>; review the proposals again`: reload the page),
    when a proposal is stale, and for anything else the CLI refuses (an unknown id, one that is no
    longer open). If the version file was written but the database did not commit, or the
    approve failed in any other way once it had started, it says "cannot tell: the new config
    version may exist; reload the proposals page before retrying".
  - Reject writes one `proposals_rejected` row. Rejecting an imported host's `hosts[<id>]`
    proposal leaves its key installed on the host: remove it by hand with the steps above (or run
    `proposals reject` on the CLI, which prints them).
  - A garbled choice (no box, more than 50, a field that is not `p<id>` with the value 1) is a bad
    request (HTTP 400 naming `ids`) and writes nothing.
- **Sign-off takes two clicks.** A configured host that is not approved, with no approval
  proposal open, shows Sign off on its page. It adds the `person` proposal
  `hosts[<id>].approved = true` (the rules of `proposals add`) and changes no config; approve it
  on the Proposals page to make the host approved. It is refused when the host is already
  approved or its approval proposal is already open.
- **Onboarding forms.** A host's page and Setup carry the forms of
  [Finishing onboarding from the board](#finishing-onboarding-from-the-board): each adds a
  `person` proposal (the rules of `proposals add`), or runs the CLI command's own function
  (Reboot now, Revert, Send a test alert).
- **Still CLI-only:** `proposals add` for the paths the board has no form for (a host's
  `windows.deploy`, `apt` block, `reboot_group`, a `hypervisors[<id>]` other than a new Proxmox
  connection), editing a proposal's value, config rollback, waivers (`--allow-new`,
  `--allow-major`, `--waive-age`), lane runs, config edits, and, on a machine you set up
  yourself, the board password (`board passwd`; on the appliance the claim sets it and console
  `R` resets it).
  The board never starts a run and changes a config only through an approve.

Every other request is a read: the board opens the state database read-only for pages, and
opens it for writing only inside an action.

### LAN access (HTTPS through nginx)

The appliance image does all of this for you: it makes the certificate, the socket directory and the nginx front on first boot, and the console shows the address and fingerprint (see "Install the appliance"). The steps below are for a machine you set up yourself.

A person on the LAN can reach the board at `https://<appliance>/` (decision 0077). nginx
terminates TLS with a self-signed certificate the board makes, and talks to the board over a unix
socket that only nginx and the board can open. The loopback port and the SSH tunnel stay exactly
as they are, and stay the way back in.

**1. Make the certificate and note its fingerprint.**

```
autohotfix board tls-init --secrets-dir /etc/autohotfix/secrets \
    --name appliance.lan --name appliance --ip 192.0.2.5
```

- It writes `board-tls.key` (mode `0600`) and `board-tls.crt` (mode `0644`) in `--secrets-dir`,
  valid for 3650 days (`--days`). It needs `openssl`; the key never shows on the terminal.
- It prints `fingerprint SHA256:<32 hex pairs>` and the names and addresses covered. Write the
  fingerprint down: `autohotfix board tls-show --secrets-dir ...` prints it again, with the
  expiry.
- Without `--name`, the names are the hostname (and `<hostname>.local` when it has no dot).
  Without `--ip`, the addresses are this machine's IPv4 addresses (not loopback or link-local).
- List every name and address people will type. The board answers only those (any other Host is
  421). Names are plain DNS names: a wildcard (`*.lan`) or a non-ASCII name is refused, since the
  board compares the Host with each name exactly (case aside) and such a name could never match.
- An existing pair is refused (`already exists: use --replace`).

**2. Make the socket directory.** The board makes its socket there with mode `0660`, owned by
the board's user and by the directory's group. Give the directory nginx's group (`www-data` on
Debian, `nginx` on Alpine) and the setgid bit, so the socket gets that group when it is made:

```
install -d -o autohotfix -g www-data -m 2750 /run/autohotfix
```

- The board gives the socket its directory's group itself, and refuses to start (exit 2) if it
  cannot; with the setgid bit it never has to.
- The directory must exist and must not be world-writable, or `board serve` refuses (exit 2)
  before it binds anything.
- `/run` is emptied at boot: create the directory again before the board starts (for example a
  `tmpfiles.d` line `d /run/autohotfix 2750 autohotfix www-data -`).

**3. Make the nginx config, test it and reload.**

```
autohotfix board nginx-conf --secrets-dir /etc/autohotfix/secrets \
    --socket /run/autohotfix/board.sock --out /etc/nginx/conf.d/autohotfix-board.conf
nginx -t && nginx -s reload
```

- Without `--out` it prints the config; with it the file is written atomically, mode `0644`.
  The config is generated: do not edit it by hand, make it again. Make it again after every
  upgrade of autohotfix too: the per-device login throttle needs the `X-Real-IP` line a newer
  config carries (see **Logins** below).
- Port 80 only redirects to HTTPS. One `default_server` on 443 presents the board certificate
  for every request (a browser sends no server name for `https://<IP>/`), TLS 1.2 and later, and
  passes the request to the socket with its `Host` unchanged. There is no HSTS: with a
  self-signed certificate it could lock a browser out after a rotation.
- Other ports: `--https-port 8443 --http-port 8080`. The redirect then names the HTTPS port.
- nginx reads the key as root when it starts or reloads; the key stays `0600`.

**4. Serve the board on the socket as well.**

```
autohotfix board serve --config-dir /etc/autohotfix --state /var/lib/autohotfix/state.db \
    --secrets-dir /etc/autohotfix/secrets --listen 127.0.0.1 --port 8080 \
    --front-socket /run/autohotfix/board.sock
```

- It needs `board-tls.crt` in `--secrets-dir` (or in `--tls-dir`, when given) and reads the names
  and addresses from it at start.
  A missing or unreadable certificate, or one with no names, is exit 2 before anything binds.
- A stale socket at the path (left by a crash) is removed. A socket another process still serves
  on is refused, and so is any other file there. The socket is removed when `board serve` exits.
- stderr gets `board: front socket ready (<n> names)`: a count, never a name or an address.
- The loopback port still serves the tunnel, with its own rules, as before.

**5. Open it in a browser.** Browse to `https://appliance.lan/` (or the address). The browser
warns that the certificate is not trusted: it is self-signed. Open the certificate details, and
go on only if its SHA-256 fingerprint equals the one `tls-init` or `tls-show` printed.

**Credential forms.** With `--keys-dir` and `--known-hosts`, `--front-socket` turns on the Setup
forms that take a secret (the import, the Proxmox connection, discover and inventory) for HTTPS
requests only. On the tunnel they stay off unless `--import-without-tls` is also given, so
enabling the front never opens them on the loopback port.

**Logins.** The LAN and the tunnel count wrong passwords separately. On the LAN they are counted
per device (per full address, IPv4 or IPv6), as nginx passes the address to the board in `X-Real-IP`:
five wrong in 15 minutes lock that device's logins for a minute (HTTP 429 "Too many attempts"),
and the right password from any other device still logs in. The appliance's claim page is
counted the same way. nginx also allows each address 10 `POST /login` or `/claim` a minute
(a burst of 5), then answers 429. On the tunnel, five wrong in 15 minutes lock tunnel logins for
a minute, and a device on the LAN never locks them. A failed LAN login logs
`board: login failed on the front (<n> in window)`, with no address; the board keeps addresses
only as a keyed hash in memory. After upgrading an install that is not the appliance, run
`board nginx-conf` again and reload nginx: a config generated before this version sets no
`X-Real-IP`, so every LAN device lands in one shared bucket and one of them can lock the others
out (the appliance regenerates its config itself).

**Rotating the certificate.** To add a name or an address, or before the certificate expires:

```
autohotfix board tls-init --secrets-dir /etc/autohotfix/secrets --replace \
    --name appliance.lan --name appliance --ip 192.0.2.5
```

- The old pair is kept as `board-tls.key.bak.<YYYYMMDDTHHMMSSZ>` and
  `board-tls.crt.bak.<YYYYMMDDTHHMMSSZ>`, mode `0600`. It is moved only once the new pair is made.
- Then run `nginx-conf` again (its header carries the fingerprint), `nginx -t`, reload nginx, and
  restart `board serve`: nginx presents the new certificate only after the reload, and the board
  reads the names only at start.
- Browsers warn again; compare the new fingerprint.

### Importing hosts from the board

The board can import discovered hosts from Setup, including the first import on a fresh appliance
(decision 0073). It does what `autohotfix import` does, with the same rules and the same writes.

**Only over an encrypted path.** The person types a password or pastes a private key into the
form, and the loopback port serves plain HTTP. So the import is off unless `board serve` gets
`--keys-dir` and `--known-hosts`, plus `--import-without-tls` (the SSH tunnel and the HTTPS front)
or `--front-socket` (the HTTPS front only; see
[LAN access (HTTPS through nginx)](#lan-access-https-through-nginx)). Any other mix of these flags
is refused (exit 2). For the tunnel:

```
autohotfix board serve --config-dir /etc/autohotfix --state /var/lib/autohotfix/state.db \
    --secrets-dir /etc/autohotfix/secrets --listen 127.0.0.1 --port 8080 \
    --keys-dir /var/lib/autohotfix/keys --known-hosts /var/lib/autohotfix/known_hosts \
    --import-without-tls
```

`--keys-dir` and `--known-hosts` are the same ones `autohotfix import` uses.
`--import-without-tls` means: the path to the board is already encrypted. Reach the board through
an SSH tunnel to the loopback port, and browse to `http://127.0.0.1:8080`:

```
ssh -L 8080:127.0.0.1:8080 <appliance>
```

Do not use the import through any other TLS proxy in front of the loopback port; use the HTTPS
front instead. Without the flags, Setup has no import form and `POST /act/import` answers 404, and
on the tunnel the same holds when only `--front-socket` turned it on.

**The form.** It is on Setup, in the unmasked view only (`/setup?mask=1` shows none). Tick 1 to 4
discovered hosts that are not in the config yet. For each, pick the host-key fingerprint that
discovery recorded; none is picked for you. Then give one login for all of them: a user, and a
password or a pasted private key (not both). A key with a passphrase is refused: use the CLI for
it. Pick the time zone, and fill in who and why.

- The board checks every field before it connects to anything. A bad field is a bad request
  (HTTP 400, naming the field, never its value) and nothing runs.
- The password and the key are never written to a log, a page, the ledger or a message. A
  pasted key lives in a private temp file for that one request, and is removed after it.
- One setup job runs at a time. A second submit while one runs gets "another setup job is already
  running (import, connection check, discover or inventory)".
  Pause and the kill switch still work during an import.
- The import runs inside the request, and the page waits for it. A submit has a 10-minute limit:
  a host not started by then is reported "not started"; submit it again.
- If the browser times out during a long import, reload Setup: the outcome appears there.

**A fresh appliance.** After `autohotfix init` and a `discover`, there is no config version yet.
Setup and About work; every other page says "Not set up yet" and points to Setup, and every other
action is refused. The import form then has one more box to tick: "I approve the first
configuration (v1) with the hosts that import successfully". The hosts that import become config
v1, approved by the form's `by`. Once a config exists, each imported host is a `hosts[<id>]`
proposal instead: approve it on the Proposals page. Approving v1 or that proposal does not sign
the host off: it is `approved: false`, and nothing is patched on it until its sign-off, or
until you turn on its Changes during the watch.

**Host access: re-key a host, forget a host key.** Setup has a **Host access** section (unmasked
view only) when the import is on or a host is cut off. It lists each host, the address its key
line allows (or `through NAT: not checked`) and the host key types pinned for it, and, for every
imported host, the exact line to paste into its `authorized_keys` by hand (for a host cut off by
an address change, one per address the appliance has now).

- **Re-key** (`POST /act/rekey`) re-imports one configured host. Pick the host, give the login
  (password or private key, as for an import) and tick the confirmation. The board logs in as the
  host's configured user and finds the host's own line, commented `autohotfix-<id>`. It adds the
  same key for the appliance's current address, proves it with a fresh login, and only then removes
  the old line. No other line is touched. It is refused, naming the reason and changing nothing,
  when there is more than one such line, when it holds another key, when a line holds the
  appliance's key in another form (other options, another comment or a word after it), or when
  it holds a control character (a Windows line ending, for example); the refusal quotes the line
  to put there. A
  host whose line already allows the current address is left unchanged, and one that already has
  both the old and the new line (an earlier re-key that stopped) is finished: the new line is
  proven and the old one removed. When the line is missing (a rebuilt host), the re-key is
  refused with the line to paste, unless you first used Forget host key and now choose the host's
  new fingerprint in the same form: then the line is installed, like an import (the login user
  must again be root or have `sudo` with `NOPASSWD: ALL`), and the key is pinned. Each attempt
  writes a `host_rekeyed` row (with `installed` and `resumed`) or a `host_rekey_failed` row, with
  `by`, `reason` and `"via": "board"`.
- **Forget host key for `<address>`** (`POST /act/forget_host_key`) is for a host that was rebuilt,
  so its SSH host key changed and every run refuses it. It removes that address's lines from the
  board's known_hosts, all key types, and nothing else (a line shared with another host is refused).
  It writes a `host_key_forgotten` row. The next re-key or import of that host shows the new
  fingerprint that discovery recorded for you to confirm, and pins it. Run a discover first if the
  host's new key was never seen.

**Where the outcome shows.** After the import the board goes back to Setup with one message, for
example `import: 2 imported (h_1a2b3c4d, h_5e6f7a8b), 0 refused, 0 did not run, 0 failed, 0 not
started; details in the Import table on Setup`. The message holds host ids, never an address.
The Import table on Setup shows each host's row. A board row carries `by`, `reason` and
`"via": "board"`. stderr gets one line of counts, with no address, name or secret.

**Stopping the board.** `board serve` treats SIGTERM like Ctrl-C. A running import finishes the
host in progress and starts no new one; the board waits up to 120 seconds for it. On a fresh
appliance, hosts that were verified but not yet written get a `host_import_failed` row with the
steps to remove their key, and no v1 is written, as with Ctrl-C on the CLI. If the import is still
running after 120 seconds, the board exits and prints
`board: stopped while an import was running`.
A second Ctrl-C during that wait ends the board at once: it prints `board: stopped at once` and
exits with status 130.

### Discover and inventory from the board

Setup can run `discover` and `inventory` (decision 0076). Both are on under the same condition
as the import: `board serve` runs with `--keys-dir` and `--known-hosts`, plus
`--import-without-tls` or (HTTPS front only) `--front-socket`. Without them Setup has neither
form and `POST /act/discover` and `POST /act/inventory` answer 404. Both forms are in the
unmasked view only; `/setup?mask=1` says "unmask to scan" and "unmask to run inventory". Each
does what the CLI subcommand does and writes the same rows, plus one `board_discover` or
`board_inventory` row with `by`, `reason`, `"via": "board"` and counts (never an address or a
range).

**Discover.** It runs before any config exists, so it works on a fresh appliance. Type up to 4
IPv4 ranges in CIDR form, one per line, and/or tick "also scan this appliance's own subnets";
fill in who and why and press Scan. A bad range, more than 4 lines, neither a range nor the box,
or more than 4096 addresses in the typed ranges is a bad request (HTTP 400 naming `cidr`; the
last says `cidr: more than 4096 addresses`) and nothing is probed. An address in both a typed
range and an own subnet is scanned once. The message is `discover: <n> addresses scanned, <k>
with SSH; see the Discover table`; the addresses are in the Discover table only.

**Inventory.** It needs a config version (on a fresh appliance, import first). The Inventory
section has one box per host, all ticked: the config's hosts, then hosts that are only in an
open `hosts[<id>]` proposal, marked "(proposed)". Untick what you want to skip, fill in who and
why and press "Run inventory". It reads the hosts and writes proposals, never config: approve
them on the Proposals page. The message is `inventory: <p> passed, <d> did not run, <n> not
started (<ids>); approve the proposals on Proposals`. A host with no key file, or a Proxmox
token that cannot be read, is that host's `did not run` or note, as on the CLI; the others
still run.

**Limits and stopping.**
- Discover, inventory, the import and the Proxmox connection check share one lock: a second
  submit while one runs gets "another setup job is already running (import, connection check,
  discover or inventory)".
- Both run inside the request, and the page waits. A submit has a 10-minute limit. Inventory
  then starts no new host: those not started are listed as "not started" with no ledger row;
  untick the hosts that finished and submit again. Discover stops scanning host keys: each SSH
  host whose key scan was skipped says "key scan not run: the board stopped or hit its 10-minute
  limit; scan again", and the message adds `<s> key scans skipped; scan again`.
- Stopping the board (Ctrl-C or SIGTERM) works the same way: inventory finishes the host in
  progress and starts no new one; the board waits up to 120 seconds. The first pass of a
  discover, the SSH probe of every address, cannot be interrupted. A small scan ends well within
  the wait, but one of thousands of addresses that do not answer can outlast it: the board then
  exits and prints `board: stopped while an import was running` (the same line for every setup
  job).

### Adding a Proxmox connection from the board

Setup can add a Proxmox connection (decision 0074). It is on under the same condition as the
import: `board serve` runs with `--keys-dir` and `--known-hosts`, plus `--import-without-tls` or
(HTTPS front only) `--front-socket`. The form is in the unmasked view of Setup, once a config
version exists (on a fresh appliance, import a host first). Without the flags there is no form
and both actions answer 404. Reach the board through the SSH tunnel described above or the HTTPS
front: you type the token secret into the page.

**Before you start.** Create an API token in Proxmox with the role from "Least-privilege
accounts" under [Hypervisor kinds](#hypervisor-kinds): `VM.Audit`, `VM.Snapshot`,
`VM.Snapshot.Rollback`, `VM.Backup` and `VM.PowerMgmt` on the managed guests, `Datastore.Audit`
and `Datastore.AllocateSpace` on the named storages only, and `Sys.Audit`. Note the token id, in
the form `user@realm!tokenname` (for example `autohotfix@pve!board`), and its secret.

**Step 1: read the certificate.** Type the URL (`https://pve1.example:8006`; any port) and press
"Read certificate". The board opens one TLS connection, takes the SHA-256 of the certificate the
server presents, and closes it without sending a request. The fingerprint is shown in uppercase
colon-hex. A URL that cannot be read gives one fixed message, "could not read a certificate from
that URL", whatever the cause.

**Step 2: confirm it and add.** Compare the fingerprint with the one Proxmox shows in its web UI:
Datacenter, then the node, then System, then Certificates (the "Fingerprint" of the certificate
in use). Tick "This matches the fingerprint Proxmox shows", or paste the fingerprint into the other
box (colons are optional). Then fill in the connection id, the token id, the token secret, and who
and why, and press Add. The board connects pinned to that fingerprint (a mismatch sends nothing),
checks the token against the API within 90 seconds, and lists the nodes' storages. Only then does
it write the secret to `proxmox-<id>.token` in `--secrets-dir` (mode `0600`, exactly the secret)
and record a `hypervisors[<id>]` proposal. The secret is not in the proposal, the ledger, a log, a
page or a message, and a failed submit never refills the field.

**Then approve it.** The proposal is not live yet. Approve it on Proposals, as for any other
config change. After that, `autohotfix inventory` (or Run inventory on Setup) proposes the guest
blocks (the `hypervisor` entry of each host); approve those the same way. The Hypervisors table on
Setup lists the connection as "proposed" until then.

**Same user, same directory.** `run`, `inventory` and `reboot` must use the same `--secrets-dir`
as `board serve`, and run as the same user. The directory must be a real directory (not a
symlink) owned by that user with mode `0700`; otherwise the board refuses before it connects,
and the engine refuses the token file (see [`--secrets-dir`](#--secrets-dir) and "Which user"
under [Board](#board)).

Only Proxmox can be added this way. VMware and Hyper-V connections, and changing or removing a
connection or its token, stay on the CLI.

### Finishing onboarding from the board

The appliance has no CLI, so the board carries every onboarding step that only a person chooses.
Each form needs who and why, like every board action; a bad field is refused (HTTP 400 naming
the field, never its value) and writes nothing. The proposal forms change no config: approve
their proposals on the Proposals page.

- **Units** (a host's page). For each unit in the config: pickup (restart, reload, drain with
  seconds, graceful with a command, or never), precheck and one health check (URL and expected
  status), or remove the health check. Empty fields keep the configured value, and the
  configured command or URL is never put back into the form, so a precheck cannot be cleared
  from the board (propose `true` to disable it). The seconds-or-command field is for drain and
  graceful only; it is refused with any other pickup. A restart or drain needs a
  precheck (decision 0016): a unit inventory proposed with `restart` and no precheck is
  completed here. A unit that is only in an open inventory proposal has no form yet: approve
  that proposal first.
- **Reboot** (a host's page). `reboot` (allowed, ask, never) and the reboot window
  (`02:00-04:00`, several separated by commas, or `none`); the window proposal keeps the host's
  deploy window and time zone. **Reboot now** is `autohotfix reboot` for that host: refused at
  once for a host that is not approved, has `reboot: never`, or is outside its reboot window
  without "outside the reboot window: yes". It then runs in the background (a reboot can take
  up to 15 minutes to come back); the result replaces the message and is in the host's rows,
  with who, why and `via: board`. Like every reboot it needs the appliance's own `/etc/machine-id`
  (the self-guard, [Reboots](#reboots)); the appliance release that ships this button has one.
  The kill switch, a hold and a second click while one runs (the host lock) run nothing.
- **Changes during the watch** (a host's page). Turn `low_risk_during_watch` on or off
  ([Watch mode](#watch-mode)).
- **Snapshots** (a host's page). Each snapshot `revert show` accepts, with what reverting loses
  (everything written on the host since the snapshot). **Revert** is `revert apply`: type the
  snapshot name to confirm; choose "the host does not answer over SSH: yes" only when it does
  not (the guest is always re-read first). The host is held before the revert starts; release
  the hold once you have checked it. Runs in the background, like Reboot now.
- **Alert channels** (Setup). The configured channels with their secret state (stored, missing,
  not needed), Send a test alert (`notify test`) and Remove (a `global.notify` proposal without
  it). Add or replace a channel by name: ntfy, webhook or email with the fields
  [Alerts](#alerts) lists, and its secret (the token for `auth: yes`, the SMTP password for a
  user). The channel is a `global.notify` proposal; the secret is stored at once as
  `notify-<name>.secret` (mode 0600) in the secrets directory, never shown again and never in the
  proposal, the ledger or the log. Re-entering only the secret of a configured channel, with its
  settings unchanged, replaces it and needs no proposal. A secret together with a change of a
  configured channel is refused: the file is read at send time, so it would reach the old
  receiver before approval. Leave the secret empty, approve the change, then enter the new
  secret (or use a new name). A change that keeps the stored secret (the secret left empty)
  says so: after approval that secret goes to the new settings, so when the receiver changes,
  enter its secret right after approval, or better, add the new receiver under a new name. A
  name that is not configured always needs its own secret: a file left by a removed or rejected
  channel of that name stays in the secrets directory but is never reused. A name that differs
  from a configured one only in case is refused. One `notify_channel_set` row records who, why, the proposal and
  whether the secret was written.

Reboot now, Revert and the channel form need the board's credential forms (its HTTPS front, as
Import). Their buttons do not show without them.

### Choosing a safety net

Setup lists each host whose guest cannot be snapshotted (for example a disk on a storage type
that has no snapshots) and that has no `hypervisor` block and no open proposal for one, under
"Choose a safety net" in the Hypervisors section (decision 0075). Per host it shows the guest,
the reason and one radio per backup storage on the guest's node, with the free space and the
space a backup needs, plus "none (no safety net)". Nothing is preselected. Storages that hold no
backups are not listed at all. A listed storage that cannot be used (not active, a field that
cannot be read, or named `none`) is shown disabled with its reason; one with less free space than
needed says "not enough free space now" and stays selectable. Fill in who and why and press
"Propose".

The list is as fresh as the last `autohotfix inventory` run: Setup makes no live call, so run
inventory again (on the CLI, or use the board) to refresh it. A host whose address changed since
that run, or whose Proxmox connection was removed, is not listed until inventory runs again; if
inventory ran again after you opened Setup, the pick is refused with "reload Setup". The engine
re-checks free space before each backup, so a choice that looked fine can still be refused later.
The choice is only a proposal: approve it on Proposals, as for any other config change. The
masked view (`/setup?mask=1`) lists the hosts but shows no form ("unmask to choose"). Only
Proxmox guests are listed.

## License

Copyright (C) 2026 GIGDATA LLC (d/b/a Lake Forest Computer)

autohotfix is free software: you can redistribute it and/or modify it under the
terms of the GNU Affero General Public License as published by the Free Software
Foundation, **version 3 only** (`AGPL-3.0-only`).

autohotfix is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the [GNU Affero General Public License](LICENSE) for more
details.

If you run a modified version of autohotfix as a network service, the AGPL
requires you to offer its source code to the users of that service.

### Commercial license

If the AGPL does not work for your organization, GIGDATA LLC offers autohotfix
under a commercial license. Contact: licensing@autohotfix.com

## Install the CLI

The appliance needs no install. To run autohotfix on a machine of your own (Python 3.12 or newer,
no dependencies), from a copy of the source:

```sh
pip install .
autohotfix --help
```

`python -m autohotfix --help` works too, without installing, from the source directory.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions require signing the
[Contributor License Agreement](CLA.md).

## Trademark

"autohotfix" is a trademark of GIGDATA LLC. The license covers the code, not the
name. See [TRADEMARKS.md](TRADEMARKS.md).
