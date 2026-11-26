# autohotfix

Automatic, tested dependency patching for servers: autohotfix finds the Python and
Node.js environments on a host, applies security and maintenance updates, checks
that the services still work, and rolls back when they don't.

Scope covers pip and npm dependency updates, apt package updates, restarts of
services left running on stale libraries, and kernel reboots.

> Status: early. The code is being prepared for public release.

## Configuration: apt

apt is **on** for every host unless its config says `"apt": {"enabled": false}`.
Upgrades that restart nothing apply at any hour. Risky ones (a package that ships or
restarts a service, or anything apt must upgrade together with one) apply only inside
the host's deploy window, and only with `hypervisor.pre_risky: "none"`; otherwise they
wait for a person. apt plans at most every 3 hours per host (index refresh, simulate,
apply), and also once each time a deploy window opens, so a short window still gets a
plan; the check for services running deleted libraries runs every hour.

Per host, the `apt` block:

```json
"apt": {"enabled": true, "exclude": ["examplepkg*"], "origins_off": ["examplevendor"]}
```

- `origins_off` lists apt **Origins or Labels**: the `o=` or `l=` value of a package
  file in `apt-cache policy`. An upgrade offered by a file whose Origin or Label is
  listed is never applied. An upgrade whose Origin and Label cannot be read is never
  applied automatically either.

## License

Copyright (C) 2026 GIGDATA LLC (d/b/a Lake Forest Computer)

autohotfix is free software: you can redistribute it and/or modify it under the
terms of the GNU Affero General Public License as published by the Free Software
Foundation, **version 3 only** (`AGPL-3.0-only`).

autohotfix is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the [GNU Affero General Public License](LICENSE) for more
details.

If you run a modified version of autohotfix as a network service, the AGPL
requires you to offer its source code to the users of that service.

### Commercial license

If the AGPL does not work for your organization, GIGDATA LLC offers autohotfix
under a commercial license. Contact: licensing@autohotfix.com

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions require signing the
[Contributor License Agreement](CLA.md).

## Trademark

"autohotfix" is a trademark of GIGDATA LLC. The license covers the code, not the
name. See [TRADEMARKS.md](TRADEMARKS.md).
