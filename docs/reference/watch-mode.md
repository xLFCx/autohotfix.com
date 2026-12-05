# Watch mode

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
