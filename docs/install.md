# Install the appliance

The appliance is a small Alpine Linux virtual machine. You install it from disk images and do
everything else in a browser: there is no shell and no SSH on it (decision 0078). It needs 2 vCPU,
2048 MB of memory and one network card on a network that can reach the hosts it will patch.

The steps, in order:

1. [Download the files](#download-the-files)
2. [Verify the download](#verify-the-download)
3. Import the disks: [Proxmox](#proxmox), or [VMware and VirtualBox](#vmware-and-virtualbox)
4. [First boot and the console](#first-boot-and-the-console)
5. [The certificate warning](#the-certificate-warning)
6. [Claiming the appliance](#claiming-the-appliance)
7. [A static address](#a-static-address), before you import any host

Later: [Forgot the password](#forgot-the-password), [Upgrading](#upgrading),
[Back up the data disk](#back-up-the-data-disk),
[Remove autohotfix from a host](#remove-autohotfix-from-a-host) and
[Rotate credentials](#rotate-credentials). What the appliance never does is listed in
[How it works](overview.md#what-the-appliance-never-does).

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
(see [Finishing onboarding from the board](reference/board.md#finishing-onboarding-from-the-board)).

## Download the files

Releases are downloaded from [autohotfix.com/download](https://autohotfix.com/download), after
you sign in with a free account whose email address you have confirmed. There are no downloads
on GitHub: each release is a `v<version>` tag there (for example `v0.1.10`) on the commit the image
is built from, and the tag's message lists the same SHA256SUMS as the download page.

The current release is 0.1.10. The first published release was 0.1.1.

![The autohotfix.com download page for 0.1.5: each release file with its size and SHA-256, then the verify steps](images/download-page.png)

Take these files from the release page for the version you want (`V` stands for its version,
for example `0.1.10`):

- `autohotfix-V-system.qcow2` and `autohotfix-V-data.qcow2`: the two disks, for Proxmox and
  other QEMU hosts.
- `autohotfix-V.ova`: the same two disks packed for VMware and VirtualBox.
- `manifest.json`: what is in the release.
- `THIRD-PARTY.txt`: every Alpine package in the image with its version and license, and where
  Alpine's sources for them are (the aports tree and the distfiles mirror).
- `SHA256SUMS` and `SHA256SUMS.sig`: the checksums and the release signature.

You need either the two qcow2 files or the OVA, not both.

## Verify the download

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

## Proxmox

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

![Proxmox Create VM, General tab: node, VM ID 100 and the name](images/proxmox-create-vm.png)

![The VM's Hardware tab: the system disk on scsi0 and the data disk on scsi1](images/proxmox-hardware.png)

![The VM's Options tab: boot order scsi0](images/proxmox-options-boot.png)

## VMware and VirtualBox

Import `autohotfix-V.ova` (VMware: File, Deploy OVF template; VirtualBox: File, Import
Appliance). It is OVF 1.0 with 2 vCPU, 2048 MB, one E1000 network card, BIOS firmware and two
disks on one SATA (AHCI) controller, the system disk first and the data disk second. Check that
both disks are there and in that order, and that the network card is on the network you want
(bridged, or the VMware equivalent), then start the VM.

## First boot and the console

The VM console is the only screen the appliance has. After the first start it prepares the data
disk, then shows:

```
autohotfix 0.1.5 - appliance

Open in a browser:   https://192.0.2.50/
Certificate SHA-256: <the certificate fingerprint>
Claim code:          ABCD-1234   (one use; gone once claimed)

Network: DHCP (eth0)  192.0.2.50
Jobs: not run yet
OS updates: not run yet

[N] network settings    [R] reset admin password    [P] power off
```

![The appliance console after the first boot: the address to open, the certificate fingerprint, the claim code and the network line](images/appliance-console.png)

If it says it is setting up the data disk, wait: the claim code appears when it is ready.
Any line that starts with a notice (a failed job, an unreadable status file) says what to look at.

## The certificate warning

The appliance makes its own certificate, so your browser warns that the connection is not
trusted. That is expected. Before you continue, compare the browser's certificate SHA-256
fingerprint (the certificate details of the warning page) with the `Certificate SHA-256:` line on
the console. If they match, you are talking to your appliance; continue. If they differ, stop:
something is between you and it.

## Claiming the appliance

Open the address from the console. The first page asks for the claim code and for the new admin
password, typed twice (at least 12 characters). Type the code as the console shows it: case and
spaces do not matter, and `O` is read as `0` and `I` or `L` as `1`. The code works once; when the
claim succeeds the code disappears from the console, the password is set, and the browser lands on
Setup, where you begin onboarding (see [Onboarding](reference/onboarding.md) and the
[Board](reference/board.md) reference). Until it is claimed, anyone who can see the
console can claim it, so claim right after the first boot.

![The claim page: the claim code from the console and the new admin password twice](images/board-claim.png)

![The board login page: the admin password only](images/board-login.png)

![The Setup page right after the claim: Discover, Scan, Import and Hypervisors, nothing imported yet](images/board-setup-after-claim.png)

![The board Home page after the first run on three imported hosts: the Needs you table](images/board-home.png)

## A static address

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
see [Onboarding](reference/onboarding.md)). If the appliance's address changes after an import,
those hosts refuse it and nothing runs on them. So choose the address first: a static address
here, or a DHCP reservation for the VM's MAC address on your DHCP server. If the address does
change, see
[When the appliance's address changed](#when-the-appliances-address-changed).

## Forgot the password

Press `R` on the console and confirm. This logs everyone out and makes a new claim code; claim
again and choose a new password. Your data, hosts and history are kept. If the reset does not
finish within 10 seconds the console stops it and says `reset failed: claim reset did not
finish`; press `R` again.

## Upgrading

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

### Upgrading to 0.1.3

0.1.3 reads, before every apt plan, whether `unattended-upgrades` installs on the host
(see [apt and unattended-upgrades](overview.md#apt-and-unattended-upgrades)). Hosts with
`apt.enabled: false` were not touched by apt before; from 0.1.3 they get read-only apt reads, the
package index refresh (`apt-get update`) and the apt alerts. Nothing is ever installed there.

### When the appliance's address changed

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
like an import, see [Importing hosts from the board](reference/board.md#importing-hosts-from-the-board)), or put the
line shown there for the host into its `authorized_keys` by hand, in place of the line commented
`autohotfix-<id>`.

A host that reaches the appliance through NAT sees, and its line allows, the NAT address, which is
never one of the appliance's own. The import and the re-key record both addresses, so such a host
is shown on Setup as `through NAT: not checked` and is never named in the banner, the console line
or the alert: the appliance cannot see the address the host sees. If the NAT address changes, the
host's runs fail (did not run); re-key it then. A host imported before this was recorded is
checked the plain way until it is re-keyed once.

## Back up the data disk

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

## Remove autohotfix from a host

The board cannot remove a host yet. To stop autohotfix reaching a host, do it on the host:

1. Remove the line commented `autohotfix-<id>` from `~<user>/.ssh/authorized_keys` of the
   host's configured user (Setup shows the id per host). From then on the appliance cannot log
   in, and every run of that host ends `did not run`.
2. On the board's Setup page, use **Forget host key** for its address, so a new machine that
   later gets the address is not trusted with the old key.
3. If you are retiring the whole appliance, do step 1 on every imported host, revoke the
   hypervisor API tokens in the hypervisor, and delete the data disk and every copy of it.

The host's packages stay as the last run left them; autohotfix leaves nothing else on a host.

## Rotate credentials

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

## The bootloader limit

The boot menu is hidden (1 second) and password-protected, which stops a person at the console
from editing the kernel command line. It cannot stop someone with access to the hypervisor: a
person who can edit the VM's settings or attach a disk can always boot something else. Guard
access to the hypervisor and to the data disk as you would any server's console.

## What the appliance runs by itself

The appliance's cron runs these jobs (times are the appliance's clock, UTC). Each one does
nothing until onboarding has given it work (no config yet), and the console's `Jobs:` line shows
the last result:

- every 5 minutes: `sample` (watch-mode samples of every host in the config, see
  [Observe](reference/observe.md));
- every 15 minutes: `notify`, which sends the open alerts to the alert channels you configure;
- every 15 minutes, at :07, :22, :37 and :52: `run`, which applies the updates the config allows
  (approved hosts, and hosts whose `low_risk_during_watch` you turned on, see
  [Watch mode](reference/watch-mode.md)). An imported host that is not signed off gets nothing;
- at 03:40: the nightly patch of the appliance's own operating system (below).

Each job also writes what it said to its own log on the data disk, which the board's
[Activity](reference/activity.md) page shows, redacted, beside the recorded events:
`/var/lib/autohotfix/appliance/log/sample.log`, `notify.log` and `run.log`, and
`/var/lib/autohotfix/appliance-root/patch.log` for the patch (owned by root, group autohotfix,
mode 0640, like the patch's status file). Each log is capped at 256 KiB and rotated once, to
`<name>.1`. Activity's Now table shows which job is running, its last result and its next start.

## Reboot needed and the nightly patch

At 03:40 on the appliance's clock, which is UTC (the image sets no timezone), the appliance patches its own operating system (Alpine packages), restarts
the services that need it and verifies they work. The console's `OS updates:` line shows the last
result. When a new kernel is installed, the console shows `reboot needed for a kernel update`;
press `P` and start the VM when it suits you.

The patch never interrupts a `run` job: it waits up to 30 minutes for the run to finish, and if
the run is still going it does not patch that night (`OS updates: did not run`, `engine pass
running`). From the second such night in a row the console adds
`! OS update blocked <n> nights in a row: an engine pass held the lock`: look at the `Jobs:` line
for a run that never ends.
