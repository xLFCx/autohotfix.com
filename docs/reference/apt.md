# Configuration: apt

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
