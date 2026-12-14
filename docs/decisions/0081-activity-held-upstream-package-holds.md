<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0081 Activity page, held upstream and package holds

Status: accepted (op 2026-12-06) · Area: G. Alerts and visibility

## Decision

The board gains an **Activity** page that shows what each autohotfix job is doing now and a merged,
redacted log of the jobs' output and the recorded events. Updates that wait on something upstream (a
pin another package sets, or a vulnerability with no fixed release yet) get their own status,
`held_upstream`, and leave Needs you for a **Held upstream** section that says what each one waits
for and clears by itself. A person can set a **package hold** on one package, with a reason and an
expiry of at most 30 days; a held package is `held_upstream` too. A vulnerability with no fixed
release raises its own alert, so nothing gets quieter than before.

## Why

The board shows what the last run decided, but not what the jobs are doing right now, what the
sample, notify and patch jobs said, or who did what. And an update blocked upstream lands in Needs
you as `refused`, asking the person to act on something they cannot fix. There is also no way to
hold back one package on purpose, with a reason and an end date.

## Rules

1. **Activity page.** Route `/activity`, nav item **Activity** between Observation and Runs. The
   page is server-rendered with no script (the board's CSP is unchanged).
   - **Now**: one row per job, `sample`, `notify`, `run` and `patch`: running since a time, idle,
     or waiting (no config yet); the last result and when, from the job's status file, a
     `did_not_run` in its own words (0021); the next time the fixed schedule runs it. While `run`
     runs, its progress file names the host, lane and step.
   - A job writes a running marker (pid and start) when it starts and removes it when it ends. A
     marker whose pid is gone reads "ended without a result", a did-not-run, never "running".
   - **Log**, newest first: the job lines and the event lines merged. Sources are exactly `run`,
     `sample`, `notify`, `patch` and `events`, each a filter link. Line counts are exactly
     5, 10, 25, 50, 100 and 200; the default is 25 and any other value is 25.
   - Job lines: the job wrapper writes each job's output, one timestamped line each, to
     `log/<job>.log` in the job status directory; `patch` writes `patch.log` beside its own status
     file, owned by root, group autohotfix, mode 0640, which the board only reads. Each log is
     capped at 256 KiB and rotated once to `<name>.1`.
   - Event lines: ledger rows, one line each. A line that refers to a run links to `/runs/<n>`,
     one that names a host to `/hosts/<id>`.
   - Every line passes through the board's redaction (0068 r7), the same as every other page.
   - A source that cannot be read shows "cannot read \<source>" in its place, and the page says so;
     never an empty log (0021). The other sources still show.
   - `?follow=1` adds a 10 second meta refresh; a link turns it on and off.
   - Only autohotfix's own jobs and ledger events are shown, never the appliance's system log.
2. **The `held_upstream` status.** A new status in the closed set: the row waits on something
   upstream, not on a person. It is never admissible, never `did_not_run`, and stored in run
   summaries like any other status. Older summaries keep their `refused` rows unchanged. The
   reason text is the row's why exactly as the lane writes it; it is also the grouping key.

   | Reason (why) | Status |
   |---|---|
   | pip: `blocked by <package> <version> requires <target><spec>` (0009) | `held_upstream` |
   | npm: `blocked by <the npm ERESOLVE line>` (0009) | `held_upstream` |
   | pip direct or transitive: `known vulnerability <ids>; no fixed release` | `held_upstream` |
   | npm transitive: `<lock path> <installed> has <ids>; no fixed release` | `held_upstream` |
   | a package hold (r4): `package hold by <by> until <YYYY-MM-DD HH:MM> UTC: <reason>` | `held_upstream` |
   | a change that would also update a held package (r4): `would pull in held package <name> (package hold by …)` | `held_upstream` |
   | a host hold (0026, 0011) | `refused`, as before |
   | apt: `phased update not offered to this host yet` | `wait`, as before (it clears by itself) |
   | pip: `known vulnerability <ids>; inventory reads disagree on the manifest` | `needs_you`, as before |
   | a fix exists but `no release at or above it can be installed` | `needs_you`, as before |

   - In `decide()`, `blocked_by` gives the verdict `held_upstream` with the reason
     `blocked by <blocked_by>` (unchanged text). A host hold (`held`) stays the verdict `hold`,
     which the run writes as `refused`. Every reader of a verdict treats `held_upstream` as it
     treats `hold`, except for the row status.
   - Every row of a vulnerable package carries `unfixed`: the sorted labels of its
     vulnerabilities that have no fixed release. A run summary writes it on every row as a list,
     `[]` when there are none; a reader of an older summary without it reads `[]`. A row whose
     other vulnerabilities have a fix keeps its status and still records its `unfixed` ones.
   - A reason not in the table above stays where it is.
3. **Held upstream section.** Home gains a **Held upstream** section after Automatic, one row per
   blocker (the why), sorted vulnerable first, then package holds, then by number of hosts. Columns:
   held by, package, hosts and trees, held at → available (each row's `installed` and `target`;
   none for an unfixed vulnerability), since (from the first-seen store), and how it clears (by
   itself when the pin moves, by itself when a fixed release appears, or `at <YYYY-MM-DD HH:MM> UTC, or Release`).
   A row is vulnerable when it carries a known vulnerability, with a fixed release (`vulns`) or
   without one (`unfixed`); this one test marks a group, sorts it first and colours the Hosts dot.
   A group with a vulnerable row, whatever its blocker (a package hold, a pin, no fixed release),
   is marked, sorted before every other group, and shows its ids after its blocker:
   `no fixed release of foo yet (CVE-…)`. A package hold on a tree or host that has since left the
   config is still listed with its Release form, and the release accepts exactly that open package
   hold; a new package hold still needs a configured tree.
   The header reads "N blocker(s) hold back M update(s)"; with none, "nothing held upstream". The host page shows the same rows for that
   host. Held upstream rows never count in Needs you.
4. **Package holds.** A person holds one package on one tree of one host: `pkg_hold_set` with host,
   tree, package, reason, by and until. Apt uses the tree `apt`. Scope is exact: no wildcards.
   - `by` and `reason` are required, 1 to 200 characters each. `until` is required and at most 30
     days from now. Renewing is a new set.
   - `pkg_hold_release` (host, tree, package, by, reason) ends it. An expired package hold is
     ignored from the next run and leaves exactly one `pkg_hold_expired` ledger line, written once,
     not every run.
   - Effect: the package is treated like `blocked_by`: no install, from the next plan, for routine
     updates and vulnerability fixes alike. A change already started finishes. A package hold never
     blocks a revert or a rollback, and no waiver bypasses it: to install a held package, release
     the hold.
   - The board offers a **Package hold** form on an update row and **Release package hold** on a
     Held upstream row (each package hold its own Release; no release-all). The CLI is `autohotfix pkg-hold set|release|list`.
   - It is a runtime control like a pause, not a config proposal (0070): it applies at once and the
     ledger is its audit. The words are "package hold" everywhere; a bare "hold" means a host hold
     (0026).
5. **Unfixed vulnerability alert.** A new source `vuln_unfixed/<host>`, one per host, priority
   `high`, the pip and npm counterpart of `apt_unoffered/<host>` (0080 r5). It opens while the
   newest run summary has a row of that host whose `unfixed` is not empty, or a `held_upstream` row
   whose `vulns` is not empty (a fix exists but a package hold or a pin keeps it out), and lists
   those packages and ids. It recovers at the first run in which no row of the host carries one (a fixed release appeared,
   or the package hold was released or the pin moved, and the row became an update, before the
   install; the package was removed or upgraded; or the advisory was withdrawn). A `did_not_run`
   row with vulnerability ids keeps the host unknown, never recovered (0021). It recovers only on a tree that was READ: every run summary records `read_trees`, and a host with an enabled pip/npm tree not listed (paused, held, lock busy, kill switch, breaker, did_not_run, not selected, no summary) is unknown, never recovered (0021). A tree is READ only when its vulnerability scan ran: with CVE checks
   off, or a failed lookup, it is not listed. A failed lookup is the existing
   `vulnerability_lookup` alert, never a recovery (0021). A package hold never silences it. A plain
   upstream pin, with no vulnerability on the row, raises no alert.

## Non-goals

- Live streaming, or any script on the board.
- Changing what the jobs do; only what they record and show.
- Shipping logs off the appliance (syslog forwarding and the like).
- Replacing the Runs page; Activity links into it.

## Anti-goals

- A held row that hides a known vulnerability: holding stops the install, never the warning.
- A log that shows what the board redacts elsewhere: host addresses, secrets, key material (0068 r7).
- A source that cannot be read shown as an empty log (0021).
- A package hold with no expiry: a forgotten hold must not hide a fix forever.

## Alternatives

- A script and a JSON endpoint polling like a live panel. Rejected: it breaks the board's no-script
  CSP, which is a security property.
- No page, and telling users to read the job output on the console. Rejected: it fails the ask.
- Keeping upstream-blocked rows `refused`. Rejected: Needs you then asks the person to act on
  something only upstream can change.

## Tests

- r1: a job killed mid-run (marker left, pid gone) reads "ended without a result", never "running".
- r1: a log line that quotes a host address is redacted as on the other pages.
- r1: an unreadable job log or ledger shows "cannot read \<source>" and the page still shows the others.
- r2: `blocked_by` gives `held_upstream` with the reason unchanged; a host hold still gives `hold` and a `refused` row.
- r2: a package with no fixed release is `held_upstream` with `unfixed` set; a row with one unfixed vulnerability beside a fix keeps its status and records it.
- r2: every summary row carries `unfixed` as a list; an older summary without it still reads.
- r4: an expired package hold is ignored and written as `pkg_hold_expired` once, not every run.
- r5: a held package with a known vulnerability still alerts, with or without a fixed release.
- r5: with CVE checks off, or an OSV lookup that failed after the inventory, the tree is not in `read_trees`.

(amended 2026-12-07, decision 0082: a bad release is `held_upstream` too, with the why `bad release: <package> <version> was rolled back on <host> <tree> at <YYYY-MM-DD HH:MM> UTC`; a change that would install one with another package uses r4's `would pull in held package <name> (bad release: …)`. In Held upstream each open bad release is its own group, sorted after package holds and before pins, with a **Release bad release** form; Clears reads `by itself when a newer release is out, or Release`. It has no expiry (it matches one exact version only), and an unreadable bad-release row is "cannot tell" like an unreadable package hold.)
