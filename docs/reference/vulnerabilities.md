# Vulnerabilities

Each `run` checks every installed package of every enabled pip and npm tree (and the apt
packages of Debian and Ubuntu hosts, below) against
[OSV](https://osv.dev) (decision 0064): for pip every distribution in the tree's venv, for
npm every entry of the lock, nested ones included.

**What is sent.** Only the ecosystem (`PyPI` or `npm`), the package name and the version,
to `global.cve.osv_url` (default `https://api.osv.dev`, https only): `POST /v1/querybatch`,
then `GET /v1/vulns/<id>` once per id per run. No host id, address, path or tree name is
sent. To turn it off:

```json
"global": {"cve": {"enabled": false}}
```

Then nothing is sent and no row mentions vulnerabilities. `osv_url` points it at a mirror.

**What the rows mean** (decision 0065). Every row of a vulnerable package carries `vulns`,
each an OSV id followed by its CVE alias when there is one, for example
`GHSA-aaaa-bbbb-cccc (CVE-2099-0001)`, and its `why` names them.

- A package the manifest names keeps its normal row and target. The why ends
  `; fixes <ids>` when the target fixes them, or says what stays open: a fix younger than
  the age floor (with the command below), a fix only in a new major (the `major` row), or
  `no fixed release for <ids>`. A vulnerable package with no other row and no fix is
  `held_upstream` (see [Held upstream and package holds](holds.md)); with no other row but a
  known fix, it is still `needs_you`.
- A pip package the manifest does not name (a transitive one) with a known fix gets its own
  row, targeting the smallest same-major release at least `min_release_age_h` old that
  fixes it. It is previewed, applied, picked up, verified and rolled back like any other
  row; the manifest is not changed. A fix that is only young is `wait`, one only in a major
  is `major`, no known fix is `held_upstream`.
- An npm package that is not direct is never fixed automatically: a `needs_you` row naming
  its lock path and the fixed version, to be fixed by updating the package that requires it.
  With no fixed release, the row is `held_upstream` instead.
- Every row of a vulnerable package also carries `unfixed`: the ids that have no fixed release
  (`[]` when every one has a fix). While any row of a host has one, the alert
  `vuln_unfixed/<host>` (high) is open, whatever the row's status: a package hold on the
  package never silences it (decision 0081; see [Alerts](alerts.md)). It is also open while a
  `held_upstream` row has a vulnerability with a fix that a package hold or a pin keeps out.
- A package hold stops the fix too: the row is `held_upstream` with the hold's why and the
  release that would fix it. Release the package hold to let the fix install.
- When OSV cannot be read (down, an error, an answer of the wrong shape or too large, more
  than 10 pages), the tree gets one row with an empty name, status `did_not_run` and why
  `vulnerability lookup failed: <why> (decision 0004)`, and the run exits 2. It is never
  read as "no vulnerabilities"; the tree's updates are still planned and applied.
  A tree whose packages could not be listed gets the why `vulnerability check could not
  read the tree: <why> (decision 0021)` instead; `vulnerability lookup failed` is used only
  when OSV itself failed.

`autohotfix explain --config-dir C --state S --vulnerable` shows only the last run's rows
with `vulns` (with `--host` / `--name` as usual).

**Installing a young fix by hand** (decision 0066). `run` never waives the age floor. A
`wait` row's why carries the command; a person runs it with who and why:

```sh
autohotfix lane pip --config-dir C --state S --keys-dir K --known-hosts F \
  --host web1 --tree /srv/app --pkg examplecore==2.0.1 \
  --waive-age --by admin --reason "CVE-2099-0001"
```

It waives the age floor for that one run and nothing else: yanked or missing releases,
downgrades, new packages, majors and range holds are still refused, and so is a package under a
package hold. Every ledger row of the
run records `waivers.waive_age: true` with `by` and `reason`. Without `--by` and `--reason`
it is refused before anything runs.

**Known limits in v1.**

- apt is checked by source package on Debian 12 and 13 and Ubuntu 22.04 and 24.04 only (see
  [apt and unattended-upgrades](../overview.md#apt-and-unattended-upgrades)). Kernel packages
  named for one ABI are excluded, advisories with no fix are counted and never alerted, and
  `apt_unoffered/<host>` (high) opens when a fix exists that the host's sources do not offer.
  For apt, the ecosystem sent to OSV carries the OS release (`Debian:13`, `Ubuntu:24.04:LTS`).
- An npm tree whose lock has workspace entries (paths outside `node_modules`) cannot be
  read, so its check is `did_not_run` on every run: the lock reader refuses such a lock,
  the tree gets one `did_not_run` row (`inventory failed: … invalid lock path …`), and its
  updates are not planned either.
