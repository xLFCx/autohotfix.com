# Release checklist (decision 0078)

Since 2026-12-14 releases are automatic: a release candidate is published once it passes the
boot lab and the browser lab. The version bump (`pyproject.toml` and the current-release lines
in the docs, `python -m tools.release_lines bump <old> <new>`), the full test suite, the build,
the signature and the leak gate all run before anything is published. The steps below are what
that automation does, and what to do by hand when a release is made by hand.

## The OVA test (optional, by hand)

The OVA import test is no longer required for a release. Do it by hand when wanted, for example
after a change to the OVF or the disk layout. Import on VirtualBox or VMware, whichever is at hand; do the VMware pass at least once per image
change.

1. Import `autohotfix-<ver>.ova`. On VMware, confirm the import raises no warning about the SATA
   (AHCI) controller or the guest OS type. The OVF declares guest type `other5xLinux64Guest` with
   hardware `vmx-13`; both must be accepted as they are. Confirm 2 vCPU, 2048 MB, one E1000 NIC.
2. Both disks are present, on one SATA (AHCI) controller, the system disk first and the data disk
   second.
3. Boot (BIOS). The console screen is readable: header `autohotfix <ver> - appliance`, the
   address, the certificate SHA-256, the claim code, the network line.
4. From a browser on that machine, open the address, compare the certificate fingerprint with the
   console, and claim: the claim page asks for the code (try it in lower case with a space) and
   the new admin password twice. After the claim the browser lands on Setup.
5. Reboot the VM. The claim code is gone from the console; log in with the password.
6. Import a second copy of the OVA. Detach its blank data disk, attach the first VM's data disk
   in its place, boot: the data disk is adopted, and the first VM's login works with the same
   password (same password, same hosts). The new VM has a new MAC, so with DHCP expect a new
   address and a new certificate fingerprint: compare it with the console again.
7. Optional: attach a foreign disk (another label) as the data disk; the console says why it was
   left untouched.

Record the result (host, version, pass or fail per step) in the release notes.

## The release steps

1. Build the images, `manifest.json` and `THIRD-PARTY.txt`; write `SHA256SUMS`
   (`tools/release.py`); sign it as a separate step (builds never sign).
2. Check the release directory the way a user will:
   `python tools/release.py verify <dir> --allowed-signers <allowed_signers>`
   It runs `ssh-keygen -Y verify` then checks every sum. It must exit 0.
3. (op) Upload to the GitHub release `v<ver>`: `autohotfix-<ver>-system.qcow2`,
   `autohotfix-<ver>-data.qcow2`, `autohotfix-<ver>.ova`, `SHA256SUMS`, `SHA256SUMS.sig`,
   `manifest.json` and `THIRD-PARTY.txt`. The patchtest image is never released.
4. (op) Publish the public key on autohotfix.com, with the one `allowed_signers` line the README
   shows, and confirm the two match.
5. Download the release as a stranger would and run the README's verify commands.
6. (op) Before the first public release: GitHub private vulnerability reporting is enabled on
   the repository, the `security@autohotfix.com` mailbox exists and is read, and
   this version's tag (`v<version>`) is pushed to `https://github.com/xLFCx/autohotfix.com`
   (`SOURCE_URL`, linked from every board page), so the source of what ships is public.
7. (op, legal) Confirm the GPL compliance approach for the Alpine packages the image ships
   (a written offer, or a source mirror for exactly the versions in `THIRD-PARTY.txt`) before
   the first public release. `THIRD-PARTY.txt` points at Alpine's aports tree and distfiles
   mirror; whether that is enough is a legal decision, not a build one.
