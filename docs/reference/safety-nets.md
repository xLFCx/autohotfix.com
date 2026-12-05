# Safety nets: snapshots and backups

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

## Hypervisor kinds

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

## `--secrets-dir`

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
