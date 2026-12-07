# Held upstream and package holds

This page explains the `held_upstream` status, the board's Held upstream section, package holds,
bad releases and the `vuln_unfixed` alert (decisions 0081, 0082).

An update that waits on something outside your control, such as another package's version range
or a vulnerability with no fixed release yet, is not a question for a person. It gets the status
`held_upstream`, stays out of Needs you, and clears by itself when the blocker moves. A package
you hold back on purpose, with a reason and an end date, is `held_upstream` too.

![The board Home page: Automatic rows waiting, then Held upstream with an unfixed vulnerability, a pin blocking a fix, and a package hold](../images/board-home.png)

## What is held upstream

A row is `held_upstream` when its why is one of these:

| Why | Clears |
|---|---|
| pip: `blocked by <package> <version> requires <target><spec>` (decision 0009) | by itself when the pin moves |
| npm: `blocked by <the npm ERESOLVE line>` (decision 0009) | by itself when the pin moves |
| pip, direct or not: `known vulnerability <ids>; no fixed release` | by itself when a fixed release appears |
| npm, not direct: `<lock path> <installed> has <ids>; no fixed release` | by itself when a fixed release appears |
| a package hold: `package hold by <by> until <date> UTC: <reason>` | at its expiry, or Release |
| a change that would also update a held package: `would pull in held package <name> (…)` | when the package hold ends |
| a bad release: `bad release: <package> <version> was rolled back on <host> <tree> at <date> UTC` (decision 0082) | by itself when a newer release is out, or Release |
| a change that would also install a bad release: `would pull in held package <name> (bad release: …)` | by itself when a newer release is out, or Release |

These stay as they were:

- A host hold (decision 0026) is still `refused`, in the board's Held section.
- An apt update not offered to this host yet (`phased update not offered to this host yet`) is
  still `wait`: it clears by itself.
- A vulnerability that has a fix that cannot be installed (`no release at or above it can be
  installed`), and a pip package whose two inventory reads disagree on the manifest, are still
  `needs_you`.

A `held_upstream` row is never installed and is never `did_not_run`. Every row of a vulnerable
package also carries `unfixed`: the ids of its vulnerabilities that have no fixed release. A row
whose other vulnerabilities have a fix keeps its status and still lists its `unfixed` ones.

## The Held upstream section

Home has a **Held upstream** section after Automatic, and each host page has the same section
for that host. Held upstream rows never count in Needs you.

- One row per blocker, with these columns: **Held by** (the blocker), **Package**,
  **Hosts / trees**, **Held at → available** (the installed version and the update it holds back;
  only the installed version for a vulnerability with no fix), **Since** (when autohotfix first
  saw the row) and **Clears** (how it ends).
- The rows are sorted: every row that holds back a known vulnerability first, then
  vulnerabilities with no fix, then package holds, then bad releases, then the rest, most rows
  first.
- A row that holds back a known vulnerability, with a fix or without one, is marked and shows
  the ids after **Held by**, for example `no fixed release of foo yet (CVE-…)`. Holding stops the
  install, never the warning: see [The vuln_unfixed alert](#the-vuln_unfixed-alert).
- The line above the table reads `N blocker(s) hold back M update(s)`. With nothing held it reads
  `nothing held upstream`. When the package holds or the bad releases cannot be read, it says
  `cannot tell` with the reason, and no Hold or Release form is shown.

On the Hosts page, `held_upstream` has its own column, **Held upstream**. A held row alone does
not turn a host's status dot amber; a held row with a known vulnerability does, with or without
a fixed release.

## Package holds

A package hold stops autohotfix from installing one package on one tree of one host, with a
reason and an end date. Use it when you know an update must wait: a vendor has not tested the
new version yet, or a release is known to break your app.

![A package hold form on an update row: hold for 14 days, by admin, with a reason](../images/board-hold-form.png)

- **Scope.** Exactly one host, one tree and one package. The tree is the tree's configured path,
  or `apt` for an apt package. There are no wildcards. Package names are compared as their
  ecosystem compares them (for pip, `Foo_Bar` and `foo-bar` are the same package).
- **Who, why and how long.** `by` and `reason` are required, 1 to 200 characters each. The length
  is 1, 7, 14 or 30 days; a package hold never lasts more than 30 days, so a forgotten one cannot
  hide a fix for ever. To renew it, set it again. A new package hold cannot end before the open
  one: release it first to shorten it.
- **Effect.** From the next run, the package is not installed: not as its own update, not as a
  vulnerability fix, and not pulled in by another package's update (that update's row reads
  `would pull in held package <name> (…)`). A change that already started finishes. No waiver
  bypasses a package hold: a hand `autohotfix lane pip` or `lane npm` refuses a held package
  whatever its `--waive-age`, `--allow-new` or `--allow-major`. To install the package, release
  the hold first.
- **Never in the way of a way back.** A package hold never blocks a revert or a rollback.
- **Reboots.** A held apt package that is reboot work is taken out of the reboot plan, for `run`,
  `autohotfix reboot` and the board's Reboot now alike.
- **apt on a host where unattended-upgrades is on.** autohotfix only watches apt there (see
  [apt and unattended-upgrades](../overview.md#apt-and-unattended-upgrades)), so an apt package
  hold cannot stop the install. The board offers no apt Hold form on such a host, and an apt
  package hold set there carries the note
  `has no effect while unattended-upgrades installs apt updates on this host`.
- **Expiry.** An expired package hold is ignored from the next run. The run writes one
  `pkg_hold_expired` ledger line for it, once.
- **When the package holds cannot be read**, the run does not run: `did_not_run` with the reason
  `cannot read package holds`, and no host is contacted (decision 0021). The same applies to
  `autohotfix reboot` and to a hand `lane` run.

A package hold is a runtime control, like a pause: it applies at once and is not a config
proposal. The ledger is its record: `pkg_hold_set` (host, tree, package, reason, by, until),
`pkg_hold_release` (host, tree, package, reason, by) and `pkg_hold_expired`. Each one is a line on
the [Activity](activity.md) page. In these pages "package hold" always means this; a bare "hold"
is a host hold (decision 0026).

### From the board

Every update row on Home (Needs you and Automatic) and on a host page has a **Package hold**
form: a length, by and why. Each package hold in the Held upstream section has its own
**Release package hold** form; there is no release-all. Each form shows the CLI command beside it.
A package hold whose tree or host has since been removed from the config is still listed and can
still be released, from the board or the CLI; a new package hold needs a configured tree.

### From the CLI

```sh
autohotfix pkg-hold set --state S --config-dir C --host web1 --tree /srv/app \
  --package examplecore --for 14d --by admin --reason "vendor has not tested 2.x"
autohotfix pkg-hold list --state S --config-dir C
autohotfix pkg-hold release --state S --config-dir C --host web1 --tree /srv/app \
  --package examplecore --by admin --reason "vendor signed off"
```

`--for` is one of `1d`, `7d`, `14d` or `30d`. `list` prints the open package holds as JSON. `set`
and `release` exit 0 when done and 2 when refused (an unknown host or tree, a name with a
wildcard, a missing `--by` or `--reason`, nothing open to release), and write nothing then.

## Bad releases

When autohotfix rolls back a change of one package because the new version failed after a good
install, the rollback is the evidence that this exact version is bad. autohotfix then holds that
version on every other host and tree that has the package, by itself (decision 0082). This is the
step a person used to do by hand after a rollback.

- **When.** The install passed its own checks, something after it failed (a pickup, a health
  check, a web reload, a service the apt package ships), and the rollback proved the old version
  healthy again. A rollback that is not proven, which holds the host, records the versions too:
  the cause is unknown, and holding one exact version elsewhere is cheap. Nothing is recorded
  when the install failed by itself (a download, a lock, a dpkg error, a broken range: that may be
  the host or the network), when nothing was installed, or when the failure stays on the old
  version too.
- **Only a change of one package.** The change must have installed exactly one package
  version (a package it added counts; an entry left at the same version does not). A change that
  moved several packages together records nothing: a pip or npm update that brought co-movers or
  a dependency with it, or an apt change set of several packages. Which one broke it is unknown,
  and holding all of them on every host would stop releases that did nothing wrong. Its row on the
  host that rolled back ends with `N packages moved together, so no single release is marked bad
  (which one broke it is unknown; hold the culprit with a package hold if it is known)`; if you
  know the culprit, set a [package hold](#package-holds) on it.
- **What.** One ledger row, `bad_release_set`, with the ecosystem (`pip`, `npm` or `apt`), the
  package (named as a package hold names it), the version, the host, tree and change tag that
  rolled it back, and `by: autohotfix`. The change row lists it in `bad_releases`.
- **Effect.** That exact version of that package, in that ecosystem, is not installed anywhere,
  from the next change on, even later in the same run: not as its own update, not as a
  vulnerability fix, and not pulled in by another update. Those rows are `held_upstream` with the
  why `bad release: <package> <version> was rolled back on <host> <tree> at <date> UTC`. A hand
  `lane` run refuses it whatever its waivers. It never blocks a revert or a rollback. In apt watch
  mode it has no effect, as for an apt package hold.
- **The host that rolled back** keeps its needs-human row (decision 0023); its text ends with
  `<package>==<version> now held on every other host as a bad release (decision 0082)`.
- **How it ends.** By itself when a newer release of the package is out: the rows then target
  the newer version, which is not held. Or by an admin, with who and why: the **Release bad
  release** form on its Held upstream row, or the CLI below. It has no expiry, because it only
  ever matches one exact version. A new rollback of the same version holds it again.
- **On the board.** Each open bad release is its own row in Held upstream, with the rows it holds
  back. Home shows every one; a host page shows the ones that hold a row of that host, or that
  the host rolled back. No new alert is sent: the failed change on the host that rolled back
  already alerts.
- **When the bad releases cannot be read**, the run, `autohotfix reboot` and a hand `lane` run do
  not run (`cannot read bad releases`), and no host is contacted (decision 0021).

```sh
autohotfix bad-release list --state S
autohotfix bad-release release --state S --kind pip --package opentelemetry-api \
  --version 1.46.0 --by admin --reason "tested 1.46.0 with our framework"
```

`list` prints the open bad releases as JSON. `release` exits 0 when done and 2 when refused (a
missing `--by`, `--reason`, `--kind`, `--package` or `--version`, a name with a wildcard,
nothing open for that version), and writes nothing then. The ledger rows are `bad_release_set`
and `bad_release_release` (ecosystem, package, version, by, reason); each one is a line on the
[Activity](activity.md) page.

## The vuln_unfixed alert

`vuln_unfixed/<host>`, priority `high`, is open while the newest run has a pip or npm row on that
host whose `unfixed` list is not empty, whatever the row's status, or a `held_upstream` row with a
vulnerability whose fix a package hold or a pin keeps out: a package hold never silences it. It is the pip and npm counterpart of `apt_unoffered/<host>`. The alert lists each tree,
package and ids, and repeats every 23 hours while it stays open (see [Alerts](alerts.md)).

It sends RECOVERED at the first run in which no row of the host carries one: the package hold
was released or the pin moved (the row is then an update), a fixed release appeared, the package
was removed, or the advisory was withdrawn. That is when the run plans the fix, before it is
installed; a failed install is then its own alert. A held vulnerable row that did not run this
time keeps the alert unknown, never recovered. It recovers only after a run
that read every enabled pip and npm tree of the host, with its vulnerability check on. A host that
was paused, held, busy or did not run, or whose check is off, is unknown, never recovered
(decision 0021). A failed vulnerability lookup is the `vulnerability_lookup` alert, never a
recovery. A plain upstream pin, with no vulnerability on the row, raises no alert.
