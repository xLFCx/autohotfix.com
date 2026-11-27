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
   - `find` over `/srv /opt /var/www /home` (maxdepth 6; `node_modules`, `.git`, `site-packages`
     pruned) for `pyvenv.cfg` under `venv`/`.venv`, and for `package.json` beside
     `package-lock.json`;
   - `stat -c %U` of the manifest;
   - `apachectl -S` / `nginx -T` (nginx: only `server_name`, `listen`, `root`, `proxy_pass` lines
     are kept);
   - `systemctl list-timers --all --no-legend`, `crontab -l` per tree owner, and the names of the
     files in the system `cron.d` directory;
   - `command -v docker podman`.

   It never reads file contents beyond these, nor logs.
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
   - A vhost is `{name, health, tree}`: health is `https://<name>/` when it listens on 443, else
     `http://<name>/`; tree is the managed tree containing its root or DocumentRoot, else null.
   - A proxied vhost (`proxy_pass` / `ProxyPass` to `127.0.0.1:<port>`) links to the unit
     listening on that port, which then gets the health URL.
5. **Listeners.** Each listening port maps to its owning unit by pid (ss `pid=`, unit MainPID).
   Owned ports are proposed as the unit's `ports`.
6. **Informational only** (stored, never proposed): kernel and reboot-required, timers, cron
   entries, container runtimes, unmanaged trees, apt upgradable counts.
7. **Proposals.**
   - One per path: `hosts[<id>].os`, `.trees`, `.units`, `.web`, and `.hypervisor` (0055), source
     `inventory`, with evidence = the facts that produced them.
   - A value equal to the current config at that path is not proposed.
   - A newer proposal supersedes an older open one at the same path (the store already does this).
8. **Storage.** Facts are stored as one document per run in `inventory` (host_id, taken_at, doc).
   The last 10 per host are kept.
9. **Failures.** A probe failure leaves that section out with its reason and proposes nothing for
   it. A host that cannot be reached is did_not_run.

## Tests

- A fixture host with a pip tree, an npm tree, a root-owned tree and a venv without requirements
  gives exactly the 2 managed trees plus 2 "not managed" notes.
- Unit mapping by ExecStart and by WorkingDirectory.
- nginx `proxy_pass` to unit health.
- An unchanged value is not proposed.
- No command outside the fixed set is run (the FakeRunner script exhausts).
