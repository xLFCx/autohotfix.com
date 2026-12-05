# Reboots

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
