<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0068 Board pages

Status: accepted (op 2026-11-28) · Area: G. Alerts and visibility

## Decision

the board shows what the engine reads (0045). It is read-only, every row says why and when (0039), and a page that cannot read its source says so.

## Rules

1. **Sources.** The data comes from the live config and the state DB, opened read-only (0063 r8 behaviour): the same readers `explain`, `needs-human`, `hold list`, `pause list` and `notify status` use. The board never writes. (amended 2026-11-28 (plan 13): pages never write; the actions of 0069 are the only writes, made through POST /act.) (amended 2026-11-29 (plan 17): `/observation` is a board page (0071).) (amended 2026-11-29 (plan 18): `/setup` is a board page (0072).) (amended 2026-12-05 (0079 r7): `/workers` is a board page, in the navigation between Hosts and Observation.)
2. **Home.**
   - **Needs you.** Rows with status `needs_you`, `needs_human`, `major` or `refused`, and open needs-human results. Each one shows its why and the exact closing command.
   - **Automatic.** Rows with status `wait`, `apply_in_window`, `queued`, `outside_window` or `watch`, each with its why and its `when`.
   - **Applied in the last 24 h.** Ledger `change_*` rows (not `change_started`) of the last 24 hours: host, kind, tag, outcome and all_checks_ran.
   - **Held.** The kill switch, the breaker, host holds and pauses (config and ledger), each with who, why and until.
   - **Open alerts.** The `open_alerts` set, with since and priority.
   - Rows with vulnerability ids show them (0065). (amended 2026-11-28 (plan 13), Did not run: Home lists every row with status did_not_run or lock_busy in the newest run_summary, with host, why and when, in its own section between Needs you and Automatic.) (amended 2026-12-06, 0081 r3/r4: Home gains **Held upstream** after Automatic: one row per blocker (a package hold is its own group, a pin groups by its "blocked by ..." text, an unfixed vulnerability per package), headed "N blocker(s) hold back M update(s)", with held by, package, hosts / trees, held at → available, since (first seen) and how it clears; `held_upstream` rows never count in Needs you; a group with a row that carries a known vulnerability (fixable or not) is marked, sorted first and shows its ids. An unreadable package-hold store is "cannot tell" for that section (0021), never "nothing held upstream". Needs you and Automatic rows, and a host's rows, carry a "Package hold" form (1, 7, 14 or 30 days), each package hold a Release form (also one whose tree or host has left the config); none is offered while the package holds cannot be read, nor for an apt row of a host whose apt mode is watch, where an apt package hold is noted as having no effect. The host page shows that host's groups. The form posts the package as `name`.)
3. **Hosts.** One row per host in the config:
   - id;
   - approved or watch;
   - paused until;
   - hold;
   - deploy and reboot windows with their time zone;
   - the newest summary's row counts per status, plus its did_not_run whys.
   - `/hosts/<id>` lists that host's rows.
   - (amended 2026-12-05 (0079 r6): `/hosts` is now the overview of 0079 r6, one row per host with its status dot, kind, the newest run's row counts, load, CPU and RAM bars, uptime, kernel and badges; the state, pause, hold, windows and did_not_run whys listed above moved to `/hosts/<id>`, which also gains the host's Workers table (0079 r7).)
4. **Runs.**
   - `/runs` lists the 50 newest `run_summary` rows, newest first, with at, outcome and reason. A `did_not_run` outcome is shown distinctly, never as passed.
   - `/runs/<ledger id>` shows that summary's rows and changes.
   - (amended 2026-12-05, op: "fix the ledger growth", launch review B6: the ledger keeps only the newest 672 `run_summary` rows (7 days of runs, 0040 amendment), so `/runs` lists the 50 newest of those, and `/runs/<id>` of a pruned run is a 404 like any unknown id. Ledger ids are never reused.)
   - (amended 2026-12-05, p27 G5: `/runs/<id>` reads the row once and renders from it, so a prune between two reads can never turn the page into "cannot tell".)
5. **About.**
   - the version;
   - the source link (`autohotfix.SOURCE_URL`), which also appears in every page's footer;
   - the outbound destinations in use:
     - the PyPI and npm registries;
     - `global.cve.osv_url` while CVE is enabled;
     - each notify channel's host name (never its path, topic or secret).
6. **Cannot tell.**
   - A source that cannot be read (config, state pairing 0059, a DB at another migration, an unreadable control row) gives HTTP 503.
   - The page says `cannot tell: <reason>` with the exception type and any row id, never an empty table.
   - No traceback is ever shown. (amended 2026-11-30 (plan 19): a stored value nested too deep to decode (RecursionError) is also cannot tell.)
   - (amended 2026-11-30, op: with no config version, `/setup` and `/about` render and every other page says "Not set up yet" (0073 r11); this is not "cannot tell".)
7. **Text.**
   - Every value passes through `_text.safe` and then HTML escaping.
   - Host ids and package names appear; addresses do not (Hosts shows the id, not `addr`).
   - Nothing about request content or clients is stored or shown.
   - (amended 2026-11-28 (plan 13), redaction: a configured host or hypervisor address is shown as "\<address of \<id>>". An addr equal to a host or hypervisor id is never redacted. A single-label addr (no dot, not an IP literal) is redacted only in free text (whys, reasons, by, messages, alert titles and the needs-human outcome), bounded by start or end, whitespace, @, :, quotes, brackets or a comma; /, ., -, ;, !, ?, = and | are not boundaries. The state file and its -wal, -shm and -journal paths are always redacted; the state directory only when no configured tree path lies under it (the same directory or a whole-segment child, compared as written and resolved).) (amended 2026-11-29 (plan 18): `/setup` is the one exception: it shows this environment's own addresses unredacted, with a one-click mask (0072 r3, r4).)

(amended 2026-12-05, launch review B3 / r6: Home starts with a banner when imported hosts no longer accept the appliance's key after an address change. It names the hosts by id, never an address, and the recovery on Setup. When this machine's addresses cannot be read it says cannot tell. Reading them runs `ip -j addr` locally and contacts no host.)

(amended 2026-12-05, launch review B8: a host's page adds, after its sign-off: Units (each configured unit's pickup, precheck and health, and its form), Reboot (policy, window, their form, and Reboot now with the serve flags), Changes during the watch (the toggle), and Snapshots (what a revert loses, and the Revert form with the serve flags). Configured commands and URLs are shown redacted and are never put back into an input. Every form is a plain POST: no script.)

(amended 2026-12-06, 0081 r1: a new page, `/activity`: Now (each appliance job running, idle, waiting, ended without a result or cannot tell, its last result and next start) and one log of the job lines and ledger events, newest first, with source and line-count links and an optional 10 second meta refresh (`?follow=1`), no script. Every line is free text under r7's full redaction; links go only to `/runs/<n>` and `/hosts/<id>`. The nav is now Home, Setup, Hosts, Workers, Observation, Activity, Runs, Proposals, About, and Home's last-run line links to Activity.)

## Tests

- Each Home section lists its statuses and nothing else.
- A did_not_run run is shown as did_not_run.
- An unreadable control row gives a 503 with "cannot tell" and the row id.
- A swapped state and config pair gives a 503.
- The DB file's size and mtime are unchanged after every page.
- A `<script>` in a reason is shown escaped.
- About lists OSV only while it is enabled, and never a channel secret or topic.
- No host address appears in any page.
