<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0078 The appliance image

Status: accepted (op 2026-12-04) · Area: H. Self-protection

## Decision

autohotfix ships as a downloadable Alpine VM image (qcow2 and OVA). A person who has never spoken to
us imports it, boots it, reads a console screen, opens `https://<address>/` in a browser, claims the
board with a code shown on that screen, and walks into the existing Setup steps with no shell, no
SSH and no docs. User data lives on a second virtual disk that survives a system-disk swap.

## Why

Today autohotfix is a Python package that only someone with a shell and patience can stand up. Op
choices 2026-12-04:

- Audience: an outsider who downloads the image and sets up the auto-updater themselves, not the
  op's own Proxmox.
- First-boot password: **B, a claim code** on the console; the password is set in the browser.
- Addressing: **B, DHCP by default plus a console menu** for a static address.
- Build: **A, Alpine's `alpine-make-vm-image` in a throwaway build VM**, content-reproducible with a
  manifest.
- OS patching: **A**, a nightly `apk upgrade` with restart and verify ships in this slice.
- Data disk: **A**, user data on a second virtual disk.
- Lab VMs approved: a disposable build VM and a qcow2 import-test VM on the build host, isolated by
  a firewall.
- OVA import: tested by the op on their own machine from a checklist.
- Console screen, [R] reset, no shell, openrc services, job cadence and a small stdlib-only image
  were played back and approved ("go ahead").

## Rules

1. **The claim.** While no admin password exists, every board page on a FRONT request is the claim
   page: the claim code plus a new password twice. The password rules are 0067 r1's.
   - The code is 8 symbols from Crockford base32 `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, shown as
     `XXXX-XXXX`. Input is normalised before comparing: upper-case, `-` and spaces removed, `O` read
     as `0`, `I` and `L` read as `1`. About 40 bits; no expiry.
   - It is stored only as the password-style scrypt line in `secrets/board-claim` (0600, owned by the
     service user, 0044 file rules). The plaintext exists only on the console and in
     `/run/autohotfix-console/claim` (root, 0600, tmpfs). It is never in a log, argv, environment,
     URL or any page.
   - The plaintext is kept only in `/run/autohotfix-console/claim` (tmpfs, root 0600, directory
     0700) so the console can show it again after a respawn; it is
     never written to persistent storage. The two consoles (tty1, ttyS0) make it under one lock in
     that directory (2026-12-04).
   - ⛔ The code is made by the console program, not by first boot: the first time the console
     gathers its state with no password and no code in `/run`, it makes one. First boot still
     writes the data-disk marker last (r5).
   - A claim writes the password through `auth.write_password`, removes the code file, fsyncs both,
     starts a session and lands on Setup. A code works once. A code from before a reset is refused
     and counted.
   - Failed claims use their own throttle channel `claim`: 5 failures within 15 minutes, then 60
     seconds, as 0067 r3. It never touches the `front` or `tunnel` counters.
   - (amended 2026-12-05, op ruling R1, launch review r9 I2) The `claim` window and lock are per
     client address (the full address, IPv4 or IPv6), as 0077 r6 amended for the front: a device that keeps entering wrong codes
     locks only itself, and never keeps the owner at another address from claiming. nginx also
     limits `POST /claim` per address (0077 r2). The appliance has no tunnel, so 0077 r6's
     "recovery path" does not exist here; the per-client windows replace it.
   - ⛔ The claim page exists only on front requests (0077 r3's marker; headers never decide it). On
     the loopback tunnel the no-password page stays, reworded to point at the console. An unreadable
     password file is "cannot tell", never "no password": it never opens the claim page.
2. **Sessions follow the password.** Every session made before the password was written, changed or
   removed ends, and a session lasts only as long as the password it was made under. [R] (r7)
   therefore ends all live sessions. Sessions stay in memory (0067 r4); the board learns of a
   change from the password file itself, not from a signal a local process could forge.
3. **Certificate names follow the file.** The board re-reads the certificate's SAN names and
   addresses when `board-tls.crt` changes, with no restart (this amends 0077 r3, which read them
   once). The names still come only from the certificate. An address change (r6) re-issues the
   certificate with `tls-init --replace`, rewrites the nginx config, runs `nginx -t`, reloads nginx
   and redraws the console with the new fingerprint. A global (non-link-local) IPv6 address from
   SLAAC goes into the certificate and onto the console.
   - (amended 2026-12-05, 0.1.1: SLAAC can finish before or after the boot's lease, so on a lab
     VM three boots made three certificates as IPv6 came late, early, late; the fingerprint the
     person checks changed on an ordinary reboot.) Only the names and the IPv4 addresses decide a
     re-issue. A new certificate still carries the IPv6 addresses present when it is made; an IPv6
     address that comes or goes alone leaves the certificate as it is.
4. **The data disk.** Disk 1 is the system (Alpine and `/opt/autohotfix`), replaced on upgrade. Disk
   2 is data: ext4, label `ahf-data`, mounted at `/var/lib/autohotfix` (owner `autohotfix`, 0750). It
   holds `state.db`, `config/` (0700), `keys/` (0700), `secrets/` (0700), `known_hosts` (0600),
   `appliance/` (status files, 0750) and the marker `.autohotfix-data`.
   - (amended 2026-12-05, launch review B4 / r9 C1: the board user is LAN-facing, and owning
     DATA let it swap `secrets/` or `appliance/` for a symlink that root then wrote and chowned
     through.) DATA is `root:autohotfix` 0750, set by first boot on every boot through the
     directory's descriptor, so the board can create, rename or remove nothing at its top level.
     The board's things live in its own subdirectories (`autohotfix:autohotfix`): `state/`
     (`state.db` and its `-wal`/`-shm`/`-journal`, 0700), `config/`, `keys/`, `secrets/` (0700),
     `ssh/known_hosts` (0700, file 0600) and `appliance/` (0750: `job-*.json`, `engine.lock`;
     since 2026-12-06 also `log/`, `running-*.json` and `progress-run.json`, r8).
     Root's things live in root's subdirectories (`root:autohotfix` 0750): `tls/` (the board TLS
     key `root` 0600 and certificate `root:autohotfix` 0640; the board reads the certificate via
     `board serve --tls-dir`, never the key) and `appliance-root/` (`patch.json` and the
     readdress stamp, 0640; since 2026-12-06 also `patch.log` and `running-patch.json`, r8). The
     marker is `root:autohotfix` 0640.
   - (amended 2026-12-05, r9 C1/I1 and the p26 review) Root opens every subdirectory of DATA
     relative to DATA's descriptor, `O_DIRECTORY|O_NOFOLLOW`, on DATA's device, with its owner
     checked: `tls/` and `appliance-root/` must be root's; the board's directories the board's or
     root's (first boot makes them as root, then chowns them). Root's operations in them go through
     that descriptor; temp names are random and `O_EXCL|O_NOFOLLOW`.
     Status files (`job-*.json`, `patch.json`, the readdress stamp) and the certificate are opened
     `O_NOFOLLOW|O_NONBLOCK`, checked regular on the descriptor and read at most 64 KiB; the marker
     at most 256 bytes. Root's certificate reads, and readdress's check of a certificate `tls.init`
     just made (`private_decode`), decode their private copy in `/run/autohotfix-tls-decode` (root
     0700, never the shared temp dir). The one exception: before the marker exists (no board
     has run on the disk), first boot copies `state/state.db` and its sides by path
     (`O_NOFOLLOW|O_NONBLOCK`, regular files only) up to 64 MiB into a private dir in `/run`.
     A link or a non-directory where a directory belongs, or another owner, stops with a "did not
     run" line and nothing written outside DATA. A TLS file with a second name (a hard link) is
     never chowned (its mode is only narrowed to 0600, as the old pair's `.bak`): the pair is
     re-issued under new inodes.
   - Decided at boot, in this order:
     - no disk 2: stop at a console message;
     - no filesystem at all: format and run first boot (r5);
     - label `ahf-data` and a marker: adopt it (no `init`, no new TLS, no new claim code when a
       password exists);
     - label `ahf-data`, no marker, and nothing but `lost+found` and partial autohotfix files:
       first boot was interrupted; resume it;
     - anything else, including a file that is not autohotfix's: foreign; stop at a console message
       and touch nothing.
   - The README documents "upgrade = attach your old data disk to the new VM".
   - (amended 2026-12-05, p27 G5) The image ships `/etc/sysctl.d/autohotfix.conf` with
     `fs.protected_hardlinks = 1` and `fs.protected_symlinks = 1` (Alpine leaves both 0), and the
     OpenRC `sysctl` service is in the boot runlevel: root's helpers work in directories the board
     user can write.
5. **First boot.** With no human input: DHCP, format disk 2 (r4), `init`, TLS key and certificate
   (`board tls-init`), the nginx config (`board nginx-conf`), services up. The marker
   `autohotfix-data v1 <state-id>` is written LAST, after `init` and TLS; the claim code is made by
   the console (r1), not by first boot. Each step is idempotent so a power loss before the marker
   resumes on the next boot. Time sync is on by default.
   - (amended 2026-12-05, launch review B4 / r9 C1) The marker is now `autohotfix-data v2
     <state-id>` for the r4 layout of 2026-12-05. A disk with the 0.1.0 marker `autohotfix-data v1`
     is a clear stop at a console message ("made by autohotfix 0.1.0 … nothing was changed"):
     there is no migration, and nothing on that disk is touched; a v1 disk never starts the
     board, a job, the patch job or readdress. Reading a candidate disk's `state.db` (resume),
     root copies it and opens the copy read-only (`immutable=1` when there is no `-wal`),
     `trusted_schema=OFF`, `cell_size_check=ON`, identifiers quoted (r9 M1).
   - (amended 2026-12-05, p27 G5) The candidate disk's `state.db` copy is also opened with `SQLITE_DBCONFIG_DEFENSIVE`
     (Python 3.12+), and its ledger is read bounded: one probe for any row that is not
     `state_init` (a NULL kind counts) and at most 2 `state_init` rows, never the whole table.
   - (amended 2026-12-05, launch review r3) The image carries no `/etc/machine-id` (every clone
     would share it; the build refuses an image that has one). openrc's `machine-id` service, in
     the `boot` runlevel (it needs `root`, the read-write remount), writes a random id at the first
     boot and keeps it afterwards. The reboot self-guard (0049) reads it; without it every reboot
     turn was did not run.
6. **Network and address change.** ifupdown-ng's interfaces file and the resolver file,
   written by a root helper. DHCP is the default; the [N] menu sets DHCP or a static IPv4 (address
   and prefix, gateway, up to two DNS servers) and opens by itself when no lease arrives within
   about 60 seconds of boot.
   - A static setting that cannot work is refused with a one-line reason and nothing is written:
     a gateway outside the prefix, a network or broadcast address as the host, or prefix /0 or /32
     with a gateway.
   - A lease or setting change triggers r3. A lease that arrives while the menu is open is shown
     under the menu; leaving the menu applies nothing. Hostname `autohotfix`. Static IPv6 is out of
     scope.
   - Example address in code, tests and docs: `192.0.2.50`.
   - (amended 2026-12-05, p27 G5) After a successful re-issue (nginx reloaded, stamp written)
     root keeps only the newest 2 `board-tls.{key,crt}.bak.<stamp>` of each file in TLS_DIR,
     through TLS_DIR's descriptor: only regular files are unlinked, never through a link.
7. **The console.** One stdlib program draws plain text on tty1 and the first serial port,
   respawned from the init table (inittab). There is no login prompt, getty, shell or sshd. Ctrl-C, Ctrl-Z
   and Ctrl-\ do nothing; if the program dies it is respawned, never replaced by a shell.
   - It shows the URL, the certificate SHA-256, the claim line (gone once claimed), the network
     mode and the patch status, and redraws when any of them changes.
   - Actions: [N] network (r6), [R] reset admin password (removes the password, ends every
     session, makes a new claim code), [P] power off (a clean shutdown; the board gets its full
     stop timeout). They run root helpers with fixed arguments.
   - (amended 2026-12-05, p27 ruling R7) The console waits at most 10 s for the claim-reset
     child (the [R] reset and the first claim code alike), then SIGKILLs it and shows "claim reset
     did not finish"; the console loop is never blocked longer.
   - (amended 2026-12-05, launch review r9 I1/M2) Every string the console draws that came from a
     file or a file name (a job's reason or time, a job name, the patch status, the stop and warn
     lines) has its control characters (C0, C1, ESC, DEL) removed, every other character outside
     printable ASCII drawn as `?` (one character is one column, so wide text cannot wrap a line),
     and is length-capped; at most 16 job files are looked at. A FIFO, a device, a link or an oversize file reads as "unreadable",
     never a hang.
   - ⛔ Honest limit, stated in the README: anyone with the hypervisor console can reach root
     through the bootloader. Console access is treated as owning the VM. The bootloader menu
     is hidden and boots after 1 second, and a master password (a fixed crypt hash of a secret
     that was generated once and discarded) stops anyone editing the kernel line from the menu
     (amended 2026-12-04: a timeout of 0 waits forever at the syslinux menu).
8. **Jobs and OS patching.** The crontab of user `autohotfix`: `*/5 * * * *` sample,
   `*/15 * * * *` notify, `7,22,37,52 * * * *` run (offset from sample). Each job exits 0 and logs
   no failure before onboarding has given it something to do. The board's openrc unit has
   `retry="TERM/150/KILL/5"` (above `board serve`'s 120 s wait).
   - The root crontab runs the patch job at `40 3 * * *` local: `apk update && apk upgrade`; when
     anything changed it runs `nginx -t`, and only if that passes reloads nginx and restarts the
     board, then verifies HTTPS `/` through the front. It takes the lock `run` takes, so it never
     runs during an engine pass.
   - If `nginx -t` fails, nginx is not reloaded, the board keeps running, and the status is
     `failed` with the first error line of `nginx -t`, shown on the console and on the board.
     Any failure is shown, never silent, and repeats each night (at most once per 23 h) until a run
     succeeds. A kernel update sets "reboot needed" on the console and the board; the appliance
     never reboots itself.
   - (amended 2026-12-05, launch review r9 I1/M3) `patch.json` is root's, in `appliance-root/`
     (r4), so the board cannot write "passed" to stop the restart chain; the engine lock it shares
     with `run` stays in the board's `appliance/` and root opens it `O_NOFOLLOW|O_NONBLOCK`, regular
     file only, never creating it. The verify request's Host is a certificate name only when it is
     a plain DNS name or address, else `localhost`.
   - (amended 2026-12-05, launch review r5) The changed packages are read from `apk upgrade
     --simulate` with any padding in apk's counter (`( 1/12)`, `(  7/100)`), so a kernel among 10
     or more changes still sets "reboot needed". Every apk-tools 3 change verb counts (Installing,
     Upgrading, Downgrading, Replacing, Reinstalling, Purging): a kernel change of any kind sets
     it. `Updating pinning` and a skipped line are not changes (G1 fix round 1).
   - (amended 2026-12-05, p27 ruling R6) The patch job never steals the engine lock: it waits up
     to 30 minutes, then the night is `did_not_run` "engine pass running". `patch.json` counts such
     nights in a row in `lock_blocked_nights` (any other result sets it to 0, capped at 999). From
     the second, the console shows one warning line, read from root's `patch.json` only and drawn
     through the same sanitiser.
   - (amended 2026-12-06, decision 0081 r1) The jobs also write what the Activity page reads. Each
     board job (`sample`, `notify`, `run`, as `autohotfix`) appends its output to
     `appliance/log/<job>.log` (one header line, then each output line, timestamped, control
     characters made `?`, a line over 2000 characters cut; `run` logs its stderr and one
     `summary outcome=... rows=...` line, never its JSON) and keeps `appliance/running-<job>.json`
     (job, pid, start; for `run`, taken once it holds the engine lock) while its command runs; `run` passes `--progress appliance/progress-run.json`, which the engine
     rewrites with the host and lane at each host and lane start and removes at the end. The patch
     job (root) writes `appliance-root/patch.log` and `appliance-root/running-patch.json`,
     `root:autohotfix` 0640 like `patch.json`, through `appliance-root/`'s descriptor and opened
     `O_NOFOLLOW`; root never writes into `appliance/` for them. Every log is capped at 256 KiB and
     rotated once to `<name>.1`. Nothing ran (no data disk, waiting for the first config): no
     marker and no log line; a `run` that finds the engine lock busy logs one `did_not_run`
     header line ending `reason=engine lock busy` and writes no marker. A log that cannot be
     written never changes a job's exit code: its status file gets
     `"log": "not written: <type>"`.
9. **Image build and manifest.** `alpine-make-vm-image` in a disposable, firewalled Alpine
   build VM. The image is BIOS and MBR, two disks, in qcow2 and OVA (a streamOptimized VMDK, an OVF
   and a `.mf`). `manifest.json`
   records the Alpine release, every package with its version and apk checksum, and the SHA-256 of
   every file we add. Two builds compare by manifest, not by bytes. The exact `.apk` files and the
   pinned script commit and sha256 are kept in a private build cache so a release rebuilds after
   Alpine's repository moves on. Nothing is pip-installed; the leak gate runs over every file the
   build adds.
   - The gate also refuses internal session names and virtual machine or container ids. The pre-push
     hook applies these two rules only to commits newer than the one it names, because older commits
     were already public and history is not rewritten; every other rule covers the full history
     (amended 2026-12-22).
   - The command `/usr/bin/autohotfix` is `exec /usr/bin/python3 -I -c '...'` that puts
     `/opt/autohotfix` on `sys.path` and runs the package's `__main__` through `runpy`: `-I` ignores
     `PYTHONPATH`, so a `PYTHONPATH` wrapper cannot import the package, and cron sets no `PATH`
     (amended 2026-12-04).
10. **Release signing.** `SHA256SUMS` is signed with an ed25519 OpenSSH key:
    `ssh-keygen -Y sign -n autohotfix-release -f <key> SHA256SUMS`, and checked with
    `ssh-keygen -Y verify -f allowed_signers -I release@autohotfix.com -n autohotfix-release -s
    SHA256SUMS.sig < SHA256SUMS` then `sha256sum -c SHA256SUMS`. The `allowed_signers` line is in
    the README. The private key stays in the private operator directory (0600). Signing is a separate
    command run after the boot test passes; the build never signs. Publishing stays with the op.
    Before `SHA256SUMS` is written, the raw bytes of every disk (both qcow2 files and the OVA's
    disks, free blocks included) are searched for denylist entries and for a resolver line with a
    private address; the build zeroes the system disk's free blocks and runs the same scan, because
    text a build step replaced or deleted otherwise stays in a freed block (amended 2026-12-22).

## Non-goals

Self-update and A/B swap of the app (OS packages ARE patched, r8) and the encrypted appliance
backup; Hyper-V; board forms for VMware or Hyper-V connections; byte-identical images; cloud-init
or OVF-property configuration; static IPv6 (SLAAC is accepted and shown); mDNS or `.local`
announcement; UEFI boot; CI and GitHub publishing; ACME or uploaded certificates; more than one
admin.

## Anti-goals

- Any default credential, key, known_hosts or fleet detail inside the image.
- A login prompt, shell, getty or sshd on the appliance.
- The claim page on plain HTTP or on the tunnel listener.
- A claim code that works twice, survives a claim, or appears in a log, argv, environment, URL, page
  (other than the console) or on disk in clear.
- Unthrottled claim guessing, or a locked claim that locks the tunnel login.
- One LAN device that keeps the owner from claiming or logging in (a global front or claim lock).
- An unsigned or unchecksummed release file, or a manifest that does not match its image.
- The appliance phoning home.
- Building the image as root on the build host's own filesystem (nbd, loop, chroot).

## Alternatives

- **A password on the console.** A secret on a screen anyone can photograph, and a default in all but
  name. Rejected by the op in favour of a one-use claim code.
- **DHCP only.** A person on a network without DHCP cannot reach the board. Rejected.
- **cloud-init or OVF properties for the address.** Hypervisor-bound and not understood by a first
  time importer. Rejected.
- **A byte-identical build (hand-assembled, fixed UUIDs).** Strongest trust, most custom boot code.
  Deferred to a later upgrade of A.
- **Packer on Proxmox.** Slow, hypervisor-bound, least reproducible. Rejected.

(amended 2026-12-05, launch review B3 / r6: (1) the console shows ONE warning line, `address changed; re-key on board Setup: <ids>` (at most 3 ids, then `+N`; the drawn line is cut to 80 columns like every console line; an id that is not an import id makes it the cannot-tell line, fix round 1 M1/M7), or `cannot tell whether imported hosts accept this key`. It is the first notice. Data source: the `cut_off` field that the notify job wrapper (`jobs.main`, run as the board user) adds to `job-notify.json` (ids, or null for cannot tell). The console reads it through `rootio` like the Jobs line, and draws it through `_clean`. It never opens the state DB. A root-owned stamp (`readdress.json`) cannot know when a host was re-keyed, so it would warn forever. A lying board can only change one sanitised line. (2) The README tells the person to keep the address (a static address, a DHCP reservation, the old MAC) before importing and across an upgrade.)

## Tests

- Claim: input normalised (`7kq4 m2xd`, `7KQ4M2XD`, `7KQ4-M2XO` accepted); a code from before a
  reset refused and counted; a second claim fails; claim failures never touch `front` or `tunnel`;
  not offered on the tunnel; an unreadable password file never opens it; a device failing once a
  minute for 2 h never refuses the owner at another address.
- Sessions: a session made before a password change is refused after it.
- Certificate names: a re-issued certificate is honoured without a restart.
- Data disk: resume after an interrupted first boot; a label without a marker plus a foreign file is
  foreign; a used data disk under a fresh system disk keeps password, certificate and state.
- Network: an unworkable static setting is refused with nothing written; a late lease while the menu
  is open applies nothing.
- Patch: `nginx -t` failing means no reload and a `failed` status with the first error line.
- Image: the QEMU boot test on the build host (user-mode networking only) and the real-nginx
  lab test run against the booted image; the OVA checklist is run by the op.
