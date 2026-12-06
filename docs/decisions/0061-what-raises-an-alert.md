<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0061 What raises an alert

Status: accepted (op 2026-11-28) · Area: G. Alerts and visibility

## Decision

an alert is a failure or a stopped writer that a person must know about. Alerts are derived from the ledger and the controls on every pass.

## Rules

1. **Shape.** An alert is `(key, title, body, since, priority)`. Nothing about alerts is stored except what was sent (0063).
2. **Sources and keys.** Each source opens an alert under its key and clears it as follows:
   - `needs_human/<host>/<tag>`: an open needs-human result (0023). It clears when acked.
   - `breaker`: a recorded breaker trip (0025). It clears on resume.
   - `hold/<host>`: an open host hold (0026). It is skipped when the hold's tag is the tag of an open needs-human result on that host, because that alert already says it. It clears on release.
   - `did_not_run/<host>`: in both of the two newest `run_summary` rows, the host has a row with status `did_not_run` or `lock_busy`. It clears when the newest summary gives the host any other status, or does not list the host.
   - `did_not_run/run`: the two newest summaries both have outcome `did_not_run` and no rows (config, state or controls unreadable). It clears when the newest one has rows or another outcome.
   - `no_run`: the newest `run_summary` is more than 3 h old. With no summary at all, the age is taken from the state DB's init row. It clears when a summary is 3 h old or newer.
   - `kill_switch`: the kill switch is set (0034). It clears when the switch is cleared. Priority low.
   - `observe/<host>`: an `observe_failed` row with no later `observe_recovered` for the same host, at least 30 min old, for a host in the live config. It clears on recovered.
   - `source_failed/<source>`: a source above could not be read (for example a control row of the wrong shape). It names the source and the row id. The other sources still run.
3. **Not alerted:** needs-you rows, watch rows, paused hosts and skipped rows. They are shown by `explain` and, later, the board.
4. **Text.**
   - The title is `autohotfix: <what> <host>`, at most 200 characters.
   - The body is at most 2000 characters and holds:
     - the reason as recorded;
     - since when;
     - the command that closes it (`needs-human ack`, `breaker resume`, `hold release`, `kill clear`, or "check the host", with the exact flags).
   - Every recorded text passes through `_text.safe`. Host ids appear, never addresses, config values or secrets.

## Tests

- Each source opens and clears its key.
- A hold whose tag matches an open needs-human result gives one alert, not two.
- One did_not_run run does not alert; two in a row do.
- A malformed control row gives `source_failed/<source>`, and the other sources still alert.

(amended 2026-11-28 (plan 12), vulnerability_lookup source: It opens when either of the two newest `run_summary` rows has a row whose why starts `vulnerability lookup failed`. It clears when the newest two have none. Its body holds the first such why, since, and "check the route to the vulnerability database (global.cve.osv_url)". Its priority is default. `did_not_run/<host>` no longer counts rows whose why starts `vulnerability lookup failed`.)

(amended 2026-12-05, op: "fix the ledger growth", launch review B6: only the newest 672 `run_summary` rows are kept (0040 amendment). A `did_not_run` streak longer than that has as `since` the oldest kept summary. `no_run` is unchanged: a run always leaves its own summary.)

(amended 2026-12-05, launch review B3 / r6: one more source, `appliance_address`. `appliance_address/<host>`, priority high, opens for each live-config host whose newest `host_imported`/`host_rekeyed` row allows a `from_addr` that is none of this machine's addresses (IPv4 and global IPv6), unless that row's `appliance_addr` differs from its `from_addr`: such a host sees the appliance through NAT and is never named (fix round 1, I1); a row without `appliance_addr` keeps the plain check. Its title names the host id, never an address. `since` is that row's time. It clears after a re-key, or when the address comes back. This machine's addresses are read only when some live host has such a row. An unreadable address list or row (for example an `ip` without `-j`) is `source_failed/appliance_address` at default priority, never the high per-host alert, and `appliance_address/` keys are held back from RECOVERED meanwhile (fix round 1, M6). It repeats by 0063 like any alert.)

(amended 2026-12-05, 0080 r5: two more sources, both per live-config host. `apt_security/<host>` opens while the host's newest COMPLETED apt plan has a pending security update that did not apply; priority high, `urgent` when a listed package is a priority package; title `<n> security updates pending on <host>`; it clears when none is pending. `apt_unoffered/<host>` opens while a vulnerability's fix is not offered by the host's apt sources (0064 r7); priority high; it clears when none is left. Both repeat by 0063. `urgent` is a new priority: ntfy priority 5, webhook value `urgent`, and mail gets the header `Importance: high` with an unchanged subject. A new one-shot event kind `notice` is delivered once per ledger row, recorded, never repeated and never recovered; it carries `apt mode <host>: unattended-upgrades is now on|off`. `did_not_run/<host>` does not count `apt_busy` rows.)

(amended 2026-12-06, 0081 r5: one more source, `vuln_unfixed/<host>`, priority high, the pip and npm counterpart of `apt_unoffered/<host>`. It opens while the newest `run_summary` has a row of the host whose `unfixed` list is not empty, whatever the row's status (a package hold never silences it); the body lists `<tree> <package>: <ids>`; `since` is the earliest `row_seen.first_seen` of those rows. It clears when no row of the host carries one. It clears only when the host's trees were READ: every run summary records `read_trees` (the `[host, tree]` pairs whose plan ran to the end, a clean zero-row tree included), and the key is held back from RECOVERED (0021, covered, never re-sent) unless every enabled pip/npm tree of the host is listed. No summary, one older than 7 days, or one without `read_trees` holds every key back; a host with no enabled pip/npm tree has no key. Plain upstream pins raise no alert. It repeats by 0063.)
