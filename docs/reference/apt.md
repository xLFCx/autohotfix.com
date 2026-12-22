# Configuration: apt

apt is **on** for every host unless its config says `"apt": {"enabled": false}`.
Upgrades that restart nothing apply at any hour. Risky ones (a package that ships or
restarts a service, or anything apt must upgrade together with one) apply only inside
the host's deploy window, and only with `hypervisor.pre_risky: "none"`; otherwise they
wait for a person. apt plans at most every 3 hours per host (index refresh, simulate,
apply), and also once each time a deploy window opens, so a short window still gets a
plan; the check for services running deleted libraries runs every hour.

When `apt-get update` cannot fetch every index (a mirror, DNS or signing-key problem), apt keeps
the old one and still exits 0. autohotfix then installs what it can see, reports the host as
`did_not_run` with apt's own message, tries again on the next run, and never treats an empty
list from that plan as "nothing pending".

Which of two modes applies is decided at every plan (decision 0080): when `unattended-upgrades`
is on (installed, periodic setting enabled, `apt-daily-upgrade` timer enabled and active),
autohotfix only watches apt packages and never installs them, kernels included; otherwise it
installs as described here. `"enabled": false` below also means watch only. Statuses: `apt_watch`
(pending, handled by `unattended-upgrades` or by you), `apt_busy` (dpkg busy, skipped quietly).
Full description: [apt and unattended-upgrades](../overview.md#apt-and-unattended-upgrades).

Per host, the `apt` block (set it with `proposals add --path 'hosts[<id>].apt.exclude'`, or
`.apt.enabled` / `.apt.origins_off`, then approve):

```json
"apt": {"enabled": true, "exclude": ["examplepkg*"], "origins_off": ["examplevendor"]}
```

- `origins_off` lists apt **Origins or Labels**: the `o=` or `l=` value of a package
  file in `apt-cache policy`. An upgrade offered by a file whose Origin or Label is
  listed is never applied. An upgrade whose Origin and Label cannot be read is never
  applied automatically either.
