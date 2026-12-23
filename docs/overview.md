# How autohotfix works

autohotfix keeps the software on your Linux servers patched without guesswork. It finds the
Python and Node.js environments on each host, applies security and maintenance updates, checks
that the services still work, and rolls back when they don't. It also applies apt package
updates, restarts services left running on stale libraries, and reboots for kernel updates.

It runs as a small virtual machine on your own network, the appliance, and you use it from a
browser: the board. A numbered decision backs every behaviour; "(decision 0058)" on this page
refers to [the decision list](decisions/README.md). The full detail of each step is in the
[reference](reference/README.md).

## Who it is for

Small IT teams and MSPs managing Linux servers: Debian 12 or 13 and Ubuntu 22.04 or 24.04
hosts that run Python or Node.js applications, ideally as guests on Proxmox VE, looked
after by a few people who cannot hand-check every update on every server.

## What it does

- **Python and Node.js dependencies.** It reads the pip and npm trees under `/srv`, `/opt`,
  `/var/www` and `/home` and updates their packages one exact, checked version at a time.
- **apt packages.** Upgrades that restart nothing apply at any hour; upgrades that ship or
  restart a service wait for the host's deploy window (decision 0036).
- **Stale libraries.** Services still running on a deleted library are restarted; when a core
  system service holds one, the host needs a reboot instead (decision 0037).
- **Reboots.** Kernel, firmware, microcode and DKMS updates are reboot work (decision 0035):
  a reboot follows the host's own reboot policy and window.
- **Vulnerabilities.** Every Python and Node.js package is checked against the OSV database,
  and the rows say which update fixes what (decision 0064).

## How it works

A host goes from discovery to automatic patching in steps, and a person signs off before
anything is patched.

1. **Discover.** The appliance scans the address ranges you give it for SSH and records each
   host's SSH host-key fingerprints. It never logs in and never writes config (decision 0052).
2. **Import.** You give a login once. The appliance installs its own key on the host, limited
   to the appliance's address, and checks that a fresh login with only that key works. The
   password or key you typed is used for that one session and never stored (decision 0053).
   The host key must be one discovery recorded, so a key is confirmed by you, never trusted on
   first use.
3. **Inventory.** The appliance reads each host's services, listeners, Python and Node.js
   trees, web servers, timers and crontabs, and, with a Proxmox connection, finds the guest that
   is the host. It writes what it found as proposals, never as config (decision 0054).
4. **Proposals and approval.** Nothing reaches the config until a person approves it. Some
   values are only ever chosen by a person: approving a host, its windows and reboot policy, a
   unit's precheck, a hypervisor connection, the alert channels (decision 0060). Approving a
   host is the sign-off.
5. **Observe.** Every 5 minutes the appliance samples each host's load, connections, sessions,
   requests and job starts, without changing anything, and keeps only hourly counts: no log
   text, client address, user name, URL or command (decision 0056). After the observation
   period it proposes a deploy window and a reboot window from the quietest hours
   (decision 0057).
   The same sample also reads each host's CPU, memory, uptime, kernel and systemd services and
   timers, read-only and without storing logs. The board's Hosts page shows each host's update
   counts and resources, and its Workers page says which services and timers are failed, warning,
   idle or not sampled, so a host near its limits or a timer that stopped firing is visible before
   it breaks (decision 0079).
6. **Patch.** For each update the appliance installs the exact version it checked, never
   "latest at run time" (decision 0001), only once that release is at least 24 hours old
   (configurable, decision 0002). It never downgrades (decision 0005), adds no new package
   without approval (decision 0006), and never applies a major version by itself: a major,
   including a 0.x minor bump, waits for you with the exact command (decision 0007). Package
   work runs as the application directory's owner, never root (decision 0012). pip installs
   come only from PyPI, and only replace packages that came from PyPI ([pip](reference/pip.md)).
   Disruptive work happens only inside the host's approved window (decision 0029), and before
   a risky apt change, a reboot or a container restart the appliance takes the host's safety
   net: a hypervisor snapshot or a Proxmox backup, after proving it is acting on the right guest
   (decision 0048), unless you set that host to take none (`pre_risky: "none"`, set explicitly).
7. **Pick up and verify.** A service is reloaded gracefully where it supports it, otherwise
   drained or restarted (decision 0018). A restart needs a precheck first, a command that fails
   when the new code would not start; a failed precheck means no restart (decision 0016). Then
   the appliance checks the outcome: the unit is active, a new process runs when a restart was
   intended, its ports listen and every health URL answers as expected (decision 0019).
8. **Roll back.** When anything fails after a pip or npm install, the old version and the old
   manifests go back, the same pickup runs on the old code, and the checks run again
   (decision 0022). A risky apt change is rolled back from the package copy saved before it
   (decisions 0028, 0046); that proves the package state, not everything a package script did.
   Anything that started and did not end with every check passing stays open as needs-human
   until a person acknowledges it (decision 0023), and two of those within 24 hours stop all
   automatic writes until a person resumes them (decision 0025). Reverting a snapshot is only
   ever done by a person, from the host's board page (decision 0027).

Every row says why and when (decision 0039). A per-host pause (decision 0033) and a kill
switch (decision 0034) stop automatic writes.

### Watch mode

A host that is imported but not signed off gets nothing, unless you turn on its "changes during
the watch". Then only the changes that need no restart, reload or reboot apply before sign-off:
a pip or npm update in a tree no service imports, and the apt upgrades that restart nothing.
Everything else shows as `watch` with the reason, and waits (decision 0058). See
[Watch mode](reference/watch-mode.md).

### Reboots

A host gets one reboot row when it needs one: a kernel or firmware package, a
`reboot-required` file, a kernel that is not the newest installed, or a core service on a
deleted library. Each host's reboot policy is `never`, `ask` (a person presses Reboot now) or
`allowed` (only inside its reboot window). Reboots go one group at a time, each host verified
before the next (decision 0031): the expected kernel runs and every service that ran before
runs again with its ports and health checks. When a new kernel fails that check, the previous
kernel is booted once and a person is asked (decision 0049). A Proxmox node is never rebooted,
and the appliance never reboots the machine it runs on. See [Reboots](reference/reboots.md).

### Downloads come first

Before an apt change starts, autohotfix downloads its packages. If a mirror does not answer after
three tries, nothing has been installed: the change is reported as did not run, and the next run
tries again (decision 0083).

### apt and unattended-upgrades

A host can already have its own installer for apt updates: `unattended-upgrades`. Two programs
installing packages on one host race for the dpkg lock, so autohotfix decides before every apt
plan (decision 0080) which of two modes the host is in.

- **`unattended-upgrades` is on: autohotfix watches.** It reads what is pending, labels it, alerts
  you and never installs, removes or holds an apt package there. That includes kernels: the reboot
  plan is handed no packages. A host that `unattended-upgrades` has brought a newer kernel on is
  still rebooted (when you allow it), as before, even when that run's apt plan could not be made.
  The only write on the host is the package index refresh: no rollback copies are downloaded.
- **`unattended-upgrades` is off: autohotfix installs**, as before 0.1.3, with the same windows,
  rollbacks and safety nets.
- **`apt.enabled: false`** in a host's config means autohotfix never installs apt packages there,
  but it still watches, labels and alerts, and runs the vulnerability check. The board gives the
  reason `apt installs off in config`. On such a host a security update that nothing will install
  (the updater is off, or its state cannot be read) is a needs-you row.

**What "on" means.** All three must hold, read with fixed read-only commands run as the SSH user:
the `unattended-upgrades` package is installed, the periodic setting is enabled
(`APT::Periodic::Unattended-Upgrade` is neither `0` nor absent, and `APT::Periodic::Enable` is not
`0`), and the `apt-daily-upgrade` timer is enabled and active. Anything else is off: an updater
that is switched off protects nothing. If the facts cannot be read, the host's apt is
`did_not_run` with the reason `could not tell whether unattended-upgrades is on`; autohotfix never
guesses "off", because a wrong guess would make two installers.

**Security and regular updates.** An update is *security* when a package file that offers it has
an archive or codename ending in `-security`; otherwise it is *regular*. A label that cannot be
read counts as security for alerting. Every apt row says which it is.

**What you are told.**

- `apt_security/<host>` opens while the host has a pending security update, in either mode, and is
  titled `<n> security updates pending on <host>`. It is `high`, and `urgent` when a listed
  package is a priority package (`openssl`, `libssl*`, kernel images (signed ones too),
  `grub*`, `shim*`, `nginx*`,
  `postgresql*`, `docker*`, `containerd*`, `openvpn*`, `openssh-server`, `sudo`, `libc6`). It is
  repeated every 23 hours while any is pending, and this includes updates that are held
  (`apt-mark hold`), kept back or phased: they are not installed, so they keep alerting. Updates
  you excluded in the config (`apt.exclude`, or an origin in `apt.origins_off`) are not alerted
  and not counted: you chose to leave them, and the host page still lists them. A kernel that the
  same run's reboot installs never alerts. It sends RECOVERED when none is
  pending. It reads the host's newest completed apt plan, so the runs between plans (apt plans at
  most every 3 hours) do not recover it. When that plan is more than 7 days old, `apt_security` and
  `apt_unoffered` are held back (neither alerted nor recovered) and the host page shows
  `(last checked <date>)`. It can fire even though `unattended-upgrades` will
  install the update within hours; it then clears itself. Regular updates never alert.
- **Needs you.** When `unattended-upgrades` has not installed a security update after its next
  run (its timer's last run is more than an hour after the update first appeared; if the timer
  cannot be read or has never run, after 48 hours), the row moves to the board's needs-you list
  with the reason
  `unattended-upgrades has not installed this (held back, filtered by its origins, or failing); see its log`.
- **A busy package system.** A dpkg or apt lock held by another process is usually the host's own
  updater at work. The plan is skipped quietly (status `apt_busy`, in neither board list). The
  second busy plan in a row, or the third in 24 hours, becomes `did_not_run` and alerts as usual.
- **A change of mode.** When a host switches (the updater is turned on or off, its timer disabled)
  you get one notice, `apt mode <host>: unattended-upgrades is now on` or `off`. A notice is
  sent once, never repeated and never recovered. Only changes of the last 7 days, for hosts still
  in the config, are sent: a channel added later does not get older ones.

**Vulnerabilities in apt packages.** The same OSV check as for pip and npm (see
[Vulnerabilities](reference/vulnerabilities.md)) covers apt, by source package, on Debian 12 and
13 and Ubuntu 22.04 and 24.04. Kernel packages named for one ABI (for example
`linux-image-6.12.57+deb13-amd64`) are left out; the kernel's own updates alert through
`apt_security`. An advisory that has no fix yet is counted on the host page and never alerts.
`apt_unoffered/<host>` (high) opens when a fix exists but the host's apt sources do not offer it,
and clears when they do.

**What leaves the appliance.** For apt, OSV is sent the package name, its source version and the
OS release as part of the ecosystem string (`Debian:13`, `Ubuntu:24.04:LTS`), and nothing else:
no host name or address. `"global": {"cve": {"enabled": false}}` turns the apt check off too.

### Alerts

The appliance tells a person when something needs them: a needs-human result, a hold, the
breaker, the kill switch, a host it cannot reach, runs that stopped, a pip or npm vulnerability
with no fixed release, or one whose fix a package hold or a pin keeps out (decisions 0061, 0081). It sends
to ntfy, a webhook or email (decision 0062), repeats an open alert at most every 23 hours while
it stays open, and sends RECOVERED when it clears (decision 0038). See
[Alerts](reference/alerts.md).

![Setup, Alert channels: a webhook, an ntfy and an email channel, each with a test button, and the form that adds or replaces a channel](images/board-setup-channels.png)

### Vulnerabilities

Each run checks every installed package of every Python and Node.js tree against
[OSV](https://osv.dev). Only the ecosystem, the package name and the version are sent; no host
name, address or path. A vulnerable package's row names the OSV and CVE ids and whether the
update fixes them (decision 0065). A fix younger than the age floor is installed only when a
person runs the command the row shows, with who and why (decision 0066). A vulnerability with
no fixed release yet is held upstream and raises its own alert, `vuln_unfixed/<host>` (high),
as does a fix that a package hold or a pin keeps out. It clears at the first run that finds a
fix it may install, or no vulnerability (decision 0081). OSV can be turned off or pointed at a
mirror. See [Vulnerabilities](reference/vulnerabilities.md).

### Held upstream and package holds

Some updates wait on something no one on your side can change: another package's version range
holds them back, or a vulnerability has no fixed release yet. These rows get the status
`held_upstream`. They stay out of Needs you, appear in a **Held upstream** section on Home and
on each host page, one row per blocker, and clear by themselves when the blocker moves
(decision 0081).

You can also hold one package back on purpose: a **package hold** on one package of one tree of
one host, with who, why and a length of at most 30 days. From the next run that package is not
installed, not even as a vulnerability fix or pulled in by another update, and no waiver gets
past it. It never blocks a revert or a rollback. A held package with a known vulnerability still
alerts: holding stops the install, never the warning. Set and release package holds from the
board or with `autohotfix pkg-hold set|release|list`. See
[Held upstream and package holds](reference/holds.md).

When a change of one package is rolled back because the new version failed its checks after a
good install, autohotfix holds that exact version on every other host and tree that has the
package: a **bad release** (decision 0082). A change that moved several packages together marks
none of them. It lifts by itself once a newer release is out, or when you release it
from the board or with `autohotfix bad-release release`. See
[Bad releases](reference/holds.md#bad-releases).

![A package hold form on an update row: hold for 14 days, by admin, with a reason](images/board-hold-form.png)

### The board

The board is the appliance's only screen besides the console: what needs you, what did not
run, what is held, what will apply by itself, what is held upstream, the hosts, the observation
data, what the jobs are doing, the runs and the open proposals (decision 0068). It is reached over HTTPS with the appliance's own certificate,
whose fingerprint the console shows (decision 0077). It shows no secret and, outside the Setup
page, no host address (decision 0067). Every action needs who and why, and is recorded
(decision 0069). See [Board](reference/board.md).

![The board Home page: Automatic rows waiting, then Held upstream with an unfixed vulnerability, a pin blocking a fix, and a package hold](images/board-home.png)

![A host page: each row of the newest run with its status, the reason and the vulnerabilities it would fix](images/board-host.png)

![Hosts: one row per host with its counts, load, CPU, RAM, uptime, kernel and badges](images/board-hosts.png)

![Workers: each host's services and timers, failed ones first](images/board-workers.png)

![Proposals: three hosts' sign-offs, waiting for approval](images/board-proposals.png)

![The Runs page listing each run with its time, outcome and row count](images/board-runs.png)

![One run's detail page: every row with its status, the reason and the vulnerabilities it fixes](images/board-run.png)

### Activity

The board's **Activity** page shows what each of the appliance's jobs is doing now (`sample`,
`notify`, `run` and the nightly `patch`): running since when, the last result and the next start.
A job that was killed reads "ended without a result", never "running". Below that is one log,
newest first, of what the jobs wrote and of the recorded events: approvals, pauses, package
holds, changes, alerts sent, each with who and why. You choose the sources and 5 to 200 lines,
and can turn on a refresh every 10 seconds. Every line is redacted like the rest of the board,
and a source that cannot be read is named, never shown as an empty log (decision 0081). It shows
only autohotfix's own jobs, never the appliance's system log. See
[Activity](reference/activity.md).

![The Activity page: what each job is doing now, then the merged log of jobs and recorded events](images/board-activity.png)

## What the appliance never does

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
    the name and installed version of every package of every tree (for apt also the OS release,
    in the ecosystem string). It is on by default; turn it
    off with `"global": {"cve": {"enabled": false}}`, or point `osv_url` at your own mirror;
  - two that come preconfigured with Alpine: the Alpine package mirror (`dl-cdn.alpinelinux.org`,
    in `/etc/apk/repositories`), which the nightly patch fetches signed packages from, and the
    public NTP pool (`pool.ntp.org`, chrony's default), which keeps the clock right.

  It also asks the DHCP server for an address and the DNS servers it is given for names.
- It does not reboot itself. A restart happens only when you press `P` and start the VM.

## What it does not do yet

- **Hosts.** Only Debian 12/13 and Ubuntu 22.04/24.04 are accepted at import. Trees are found
  only under `/srv`, `/opt`, `/var/www` and `/home`.
- **Hypervisors.** Proxmox VE is the only kind verified on a real node. VMware ESXi/vCenter and
  Hyper-V are experimental, tested against fakes only, and cannot be added from the board.
  Backups to Proxmox Backup Server have not been verified on a real node.
- **Majors.** A major version update is never applied automatically.
- **Vulnerabilities.** A vulnerable npm package that is not a
  direct dependency is never fixed automatically. An npm tree whose lock has workspace entries
  cannot be read.
- **pip.** Packages that did not come from PyPI (a private index, a local build, an old
  `.egg-info` install) are never updated; a host that reaches PyPI only through a proxy set in
  pip's config ends did-not-run.
- **The board.** It cannot yet: add a VMware or Hyper-V connection; rotate a Proxmox API token
  or a host's SSH key; remove or change a hypervisor connection; un-approve or remove a host;
  clear a unit's precheck; edit a proposal's value or roll the config back; set a host's
  `windows.deploy`, `apt` block or `reboot_group`; grant a waiver or run a single lane; or change
  the board password while logged in (console `R` resets it). The full list is at the top of the
  [install guide](install.md).
