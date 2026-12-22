<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0054 Inventory

Status: accepted (op 2026-11-27) · Area: I. Onboarding

## Decision

Inventory reads an imported host without changing it and turns what it finds into proposals, never
into config.

## Why

Writing a host's trees, units and web servers by hand is slow and error prone, but guessing a
graceful pickup command is worse. Inventory reports facts, proposes the safe defaults (`restart`,
the web server's own reload) and lets a person edit them at sign-off.

## Rules

1. **Read-only, fixed argv only.** It reads:
   - `/etc/os-release`, `uname -r`, `/var/run/reboot-required`;
   - `systemctl list-units --type=service --all --plain --no-legend` and
     `systemctl show -p ExecStart,WorkingDirectory,User,MainPID,ActiveState,FragmentPath <unit>...`;
   - `ss -Htlnp`;
   - `find -H` over `/srv /opt /var/www /home` (maxdepth 6; `node_modules`, `.git`,
     `site-packages` pruned) for `pyvenv.cfg` under `venv`/`.venv`, and for `package.json` beside
     `package-lock.json`;
   - `stat -c %U` of the manifest;
   - `apachectl -S` / `nginx -T` (nginx: only `server_name`, `listen`, `root`, `proxy_pass` lines
     are kept);
   - `systemctl list-timers --all --no-legend`, `crontab -l` per tree owner, and the names of the
     files in `/etc/cron.d`;
   - whether `apachectl`, `nginx`, `docker` and `podman` exist, one binary per call with
     `sh -c 'command -v "$1"' sh <binary>` (the name is data, never part of the script);
   - `ip -o link`, the host's MACs for matching (0055);
   - `apt list --upgradable`.

   It never reads file contents beyond these, nor logs.
   - (amended 2026-11-27 (plan 8 final review): the text named `command -v docker podman` and left
     out `find -H`, `ip -o link` and `apt list --upgradable`; it now lists the commands the code
     runs.)
   - (amended 2026-12-01, op: the board also runs inventory, from Setup, through the same per-host loop (0076 r3). Hosts not reached on stop or the 10-minute limit are `not_started` and write no ledger row.)
2. **Trees.**
   - pip: a dir with `venv/` or `.venv/` holding `pyvenv.cfg` AND a `requirements.txt` gives
     `{path, kind: pip, owner, manifest: requirements.txt, units, enabled: true}`. A venv with no
     `requirements.txt` is reported "not managed: no requirements.txt".
   - npm: a dir with `package.json` + `package-lock.json` is kind npm, manifest `package.json`.
   - A root-owned manifest is reported "not managed: root-owned tree" (0012), not proposed.
3. **Unit to tree.** A unit imports a tree when its ExecStart argv[0] is under `<tree>/venv/bin/`
   or `<tree>/.venv/bin/`, or (for node/npm) its WorkingDirectory equals the tree or lies under
   it. Each importing unit gets a proposed unit `{name, pickup: "restart"}`.
4. **Web.** Apache present gives `{server: apache, configtest: "apachectl configtest", reload:
   "apachectl graceful"}`. nginx present gives `{server: nginx, configtest: "nginx -t", reload:
   "systemctl reload nginx"}`.
   - A vhost is `{name, health, tree}`: health uses port 443 when the vhost listens on it, else
     80, else its lowest port; the scheme is `https` for 443 or a `listen ... ssl`, else `http`;
     a port other than the scheme's default is kept in the URL (`https://<name>:8443/`). A vhost
     that listens only on a unix socket gets no health URL (a note). tree is the managed tree
     containing its root, else null.
   - An nginx vhost that proxies (`proxy_pass` to `127.0.0.1:<port>`) links to the unit listening
     on that port, which then gets the health URL.
   - Apache: `apachectl -S` names the vhosts and ports only, so an Apache vhost has `tree: null`
     and no proxy link, with a note saying so.
   - (amended 2026-11-27 (plan 8 final review): the text promised https only on 443, a tree from
     DocumentRoot and a ProxyPass link; it now says what the probes can see.)
5. **Listeners.** Each listening port maps to its owning unit by pid (ss `pid=`, unit MainPID).
   Owned ports are proposed as the unit's `ports`.
6. **Informational only** (stored, never proposed): kernel and reboot-required, timers, cron
   entries, container runtimes, unmanaged trees, apt upgradable counts. A crontab is reduced as
   it is read to its entry count and the first word of each command; environment lines, inline
   assignments and every argument are dropped, never stored (0044). No `crontab` command (cron
   not installed) is zero entries with a note, and a missing `/etc/cron.d` is no files: neither
   is a failure.
   - (amended 2026-11-27 (plan 8 final review): how crontabs are reduced, and the two absent-cron
     cases.)
7. **Proposals.**
   - One per path: `hosts[<id>].os`, `.trees`, `.units`, `.web`, and `.hypervisor` (0055), source
     `inventory`, with evidence = the facts that produced them.
   - `trees`, `units` and `web` are MERGED onto the config's current list before anything is
     compared, keyed by `path`, unit `name` and web `server` (vhosts by `name`). The merge is
     fill-only: an entry the operator wrote keeps every field it has and only gains fields it
     lacks; a tree gains newly found importing units, appended after the operator's; an entry
     found that the config does not have is appended. A configured entry that was not found is
     kept and listed in the evidence as "configured, not found", never removed.
   - A value (after the merge) equal to the current config at that path is not proposed, and any
     open `inventory` proposal at that path is superseded.
   - A newer proposal supersedes an older open one at the same path (the store already does this).
   - Every proposal's evidence records `base_version`, the config version it merged against (null
     with no config). Approve refuses an `inventory` proposal whose `base_version` is not the
     current version ("proposal \<id> was made against config version N, config is at M: re-run
     inventory"; `proposals approve` exit 5), so a stale proposal cannot undo an operator's edit.
   - (amended 2026-11-27 (plan 8 final review): the merge semantics, `base_version` and
     supersede-on-equal were not written down.)
8. **Storage.** Facts are stored as one document per run in `inventory` (host_id, taken_at, doc).
   The last 10 per host are kept.
9. **Failures.** A probe failure leaves that section out with its reason and proposes nothing for
   it. A host that cannot be reached is did_not_run.
   - A unit that is not loaded (no unit file) but still running fails the services section: its
     command cannot be read, so which tree it imports is unknown. Not-loaded inactive units are a
     note. A unit with several ExecStart lines (a oneshot) is noted and its command not read.
   - (amended 2026-11-27 (plan 8 final review): the two unit cases were not written down.)
   - (amended 2026-12-22: a not-loaded unit in state `failed` runs nothing and is a note too. A
     package removed while its service was failed leaves one until `reset-failed` or a reboot.)

## Tests

- A fixture host with a pip tree, an npm tree, a root-owned tree and a venv without requirements
  gives exactly the 2 managed trees plus 2 "not managed" notes.
- Unit mapping by ExecStart and by WorkingDirectory.
- nginx `proxy_pass` to unit health.
- An unchanged value is not proposed.
- No command outside the fixed set is run (the FakeRunner script exhausts).
