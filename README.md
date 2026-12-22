![autohotfix logo: a rounded square with a terminal prompt](docs/images/brand/mark.svg)

# autohotfix

Status: 0.1.10, the current release (0.1.1 was the first to be published; 0.1.0 was tagged, never
published).

autohotfix is a self-hosted appliance for small IT teams and MSPs managing Linux servers. It
finds the Python and Node.js environments on each host, applies security and maintenance
updates, checks that the services still work, and rolls back when they don't. Scope covers pip and npm dependency updates, apt
package updates, restarts of services left running on stale libraries, and kernel reboots.

- **Tested updates.** Every pip and npm update is an exact version, at least 24 hours old by
  default. A service gets a precheck before any restart, and after the change the appliance
  checks the service, its ports and its health checks.
- **Automatic rollback for dependency updates.** When a pip or npm update fails its checks, the
  old version goes back and is checked again. Before a risky OS change or a reboot, the
  appliance takes a hypervisor snapshot or backup first, unless you set that host to take none.
- **Runs on your network, no phone-home.** A virtual machine you run yourself, used from a
  browser. No telemetry, no update check against our servers, no account needed to run it.

Only the newest release gets fixes; see [SECURITY.md](SECURITY.md) for how a fix reaches an
appliance.

![The board Home page after the first run on three imported hosts: the Needs you table](docs/images/board-home.png)

## Quick links

- Download: [autohotfix.com/download](https://autohotfix.com/download) (free account). Each
  release is also a `v<version>` tag on GitHub whose message lists the release's SHA256SUMS.
- [Verify the download](docs/install.md#verify-the-download)
- [Install guide](docs/install.md)
- [How it works](docs/overview.md)
- [Network and firewall](docs/network.md)
- [Reference](docs/reference/README.md)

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
  - `https://api.osv.dev` (the vulnerability database, see [Vulnerabilities](docs/reference/vulnerabilities.md)):
    the name and installed version of every package of every tree (for apt also the OS release,
    in the ecosystem string). It is on by default; turn it
    off with `"global": {"cve": {"enabled": false}}`, or point `osv_url` at your own mirror;
  - two that come preconfigured with Alpine: the Alpine package mirror (`dl-cdn.alpinelinux.org`,
    in `/etc/apk/repositories`), which the nightly patch fetches signed packages from, and the
    public NTP pool (`pool.ntp.org`, chrony's default), which keeps the clock right.

  It also asks the DHCP server for an address and the DNS servers it is given for names.
- It does not reboot itself. A restart happens only when you press `P` and start the VM.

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

## Install the CLI

The appliance needs no install. To run autohotfix on a machine of your own (Python 3.12 or newer,
no dependencies), from a copy of the source:

```sh
pip install .
autohotfix --help
```

`python -m autohotfix --help` works too, without installing, from the source directory.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions require signing the
[Contributor License Agreement](CLA.md).

## Trademark

"autohotfix" is a trademark of GIGDATA LLC. The license covers the code, not the
name. See [TRADEMARKS.md](TRADEMARKS.md).
