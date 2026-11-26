<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0051 Hypervisor kinds

Status: accepted (op 2026-11-26) · Area: H. Self-protection

## Decision

All kinds sit behind one `Backend` interface. The engine never branches on `kind` except through
`Backend.supports`: proxmox `{"snapshot", "backup", "restart_ct"}`; vmware and hyperv
`{"snapshot"}`. VMware and Hyper-V are experimental and say so in the README.

## Why

The rules of 0048 must read the same for every hypervisor. Differences stay inside a backend, where
each one is built from fixed requests and tested against recorded responses.

## Rules

1. `pre_risky: "backup"` on a kind without `backup` is `needs_you` "backup nets are Proxmox-only for
   now; use pre_risky snapshot". Only a Proxmox `lxc` guest gets a container restart.
2. **VMware** uses `SessionManager.Login`, then `SearchIndex.FindByUuid(instanceUuid=true,
   vmSearch=true)`. Properties come from `PropertyCollector.RetrievePropertiesEx`: device MACs,
   committed bytes per datastore, the datastores' free space, and `snapshot`. It calls
   `CreateSnapshot_Task(name, description, memory=false, quiesce=false)`,
   `RemoveSnapshot_Task(removeChildren=false)` and `RevertToSnapshot_Task`, waiting on
   `Task.info.state`, and logs out at the end of each use.
3. **Hyper-V** runs `ssh ... powershell.exe -NoProfile -NonInteractive -EncodedCommand <base64
   UTF-16LE>` with ONE constant script per operation. Inputs travel as JSON on stdin and are never
   put into the script text (0043). Each script ends by writing one JSON object. The operations are:
   read the VM (MACs, snapshot location, VHD sizes, free space of the snapshot volume), take a
   checkpoint (the VM's own checkpoint type is not changed), list, remove, and restore then start
   the VM if it was running.
4. All names and ids are checked against fixed patterns before use; XML is built by an XML library,
   never by string formatting (0043).
5. A failed probe, API error or timeout before a write is did_not_run (0021).

## Tests

- The engine's tests run against a fake backend with each `supports` set; no test names a kind.
- A backup request on vmware or hyperv is `needs_you` with the message above.
- Each backend is driven by recorded or fake responses: take, list, remove, revert, an error and a
  timeout. No test touches a network.
- No Hyper-V script text contains an input value.
