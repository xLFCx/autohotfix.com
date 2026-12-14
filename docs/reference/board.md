# Board

A loopback-only web board shows what autohotfix knows: Home (what needs you, what did not run,
what is held, what will apply by itself, what is held upstream, how many proposals are open), Setup (what discover found,
what import did, the hypervisors and what each host still needs; the one page that shows this
environment's own addresses, with a one-click mask, `/setup?mask=1`; decision 0072), Hosts and one
host, Workers, Observation (each host's observation status, a 24-hour busyness strip and the window preview
from the data so far, with the observe actions of decision 0076), Activity (what each job is doing
now and a merged log of the jobs and the recorded events; decision 0081), Runs and one run,
Proposals, and About (version, source link and the outbound destinations by host name). It shows no secret, no
host address (Setup excepted) and no channel topic (decisions 0067, 0068), and it can run the
actions below. A why the engine recorded that quotes an address (an ssh error) or a directory (a
missing key) is redacted when the page is built: a host or hypervisor address becomes `<address of
web1>`, and the config, secrets and state locations and the keys directory become `<config-dir>`,
`<secrets-dir>`, `<state-dir>`, `<state>` and `<keys-dir>`.

The redaction compares each configured tree path as written and as resolved on the appliance. The
trees live on remote hosts, so resolving them there finds nothing: in practice the resolved form
only adds anything for the state directory.

**Set the password.** It is at least 12 characters and is never taken from argv:

```
autohotfix board passwd --secrets-dir /etc/autohotfix/secrets          # asks twice
printf '%s\n' "$PASSWORD" | autohotfix board passwd --secrets-dir /etc/autohotfix/secrets --stdin
```

Until it is set, every path answers "set a password" (HTTP 503), except `/static/board.css`, which
is served so that page is styled (0067 r1). The hash (scrypt) is stored in
`board-admin.scrypt` in the secrets directory, mode 0600.

**Serve it on loopback.** The board listens on `127.0.0.1` or `::1` only; any other address is
refused (exit 2) before a socket is made:

```
autohotfix board serve --config-dir /etc/autohotfix --state /var/lib/autohotfix/state.db \
    --secrets-dir /etc/autohotfix/secrets --listen 127.0.0.1 --port 8080
```

A session ends after 30 minutes idle or 12 hours in all, and five wrong passwords in 15 minutes
lock logins for a minute. The request log on stderr holds the method, the path (no query string)
and the status, and nothing else.

**Reach it from a browser.**
- From the LAN over HTTPS, use the nginx front the board sets up itself: see
  [LAN access (HTTPS through nginx)](#lan-access-https-through-nginx). The rest of this list is
  about the loopback port.
- The session cookie is `Secure`. Over plain `http://127.0.0.1:8080` Chrome and Firefox accept it
  (they treat loopback as a secure context); Safari may drop it. Put nginx with TLS in front, or
  use an SSH tunnel (`ssh -L 8080:127.0.0.1:8080 board.example.test`) and browse to the tunnel's
  `127.0.0.1` end.
- Any reverse proxy on the loopback port must send `Host: 127.0.0.1`
  (nginx: `proxy_set_header Host 127.0.0.1;`). The board answers every other Host name with 421,
  which stops a DNS-rebinding page.
- A POST (login, logout, an action) is accepted only when its `Origin` equals the request's own
  origin, and
  the board sees `http://127.0.0.1`. A browser at `https://board.example.test` sends that name as
  its Origin, so the proxy must rewrite exactly that one origin, or every login gets 403:

```
# in the http context, outside any server block
map $http_origin $board_origin {
    "https://board.example.test" "http://127.0.0.1";
    default                      $http_origin;
}
server {
    listen 443 ssl;
    server_name board.example.test;
    ssl_certificate     /etc/autohotfix/tls/fullchain.pem;
    ssl_certificate_key /etc/autohotfix/tls/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host 127.0.0.1;
        proxy_set_header Origin $board_origin;
    }
}
```

  The `map` goes in the `http` context (for example in `conf.d/`), not inside `server`. The
  key is the Origin exactly as the browser sends it: when the site is not on port 443 it
  includes the port (`"https://board.example.test:8443"`), or the rewrite never matches and
  every POST gets 403. Any other Origin still passes through unchanged and is refused.

**Which user.** Run `board serve` as the owner of the state database, with write access to the
state directory. SQLite makes `state.db-wal` and `state.db-shm` there on the first read, even
though the board opens the database read-only; without that access every page answers 503. A
page never writes the database file; only an action does (a ledger row, or a sign-off's
proposal), and nothing else is written to disk except the next config version an approve writes.

Run `board serve` as the same user that runs `run`, `inventory` and `reboot`, with the same
`--secrets-dir`. The board writes a Proxmox token file as its own user (see
[Adding a Proxmox connection from the board](#adding-a-proxmox-connection-from-the-board)), and
the engine accepts that file only when it is owned by the user it runs as. The board refuses to
add a connection when `--secrets-dir` is not a directory (not a symlink) owned by its user with
mode `0700`.

**Actions.** Each page shows, next to the CLI command, a form for the same change (decisions
0069, 0070, 0075, 0076, 0081). There are sixteen in the table below. The Setup jobs (import, the
Proxmox connection check and add, discover and inventory) are more, each described in its own
section below:

| Action | Where | Fields |
|---|---|---|
| `pause_set` | Hosts and the host page | host, length: 1 h, 4 h, 24 h or 7 d |
| `pause_release` | Hosts, the host page, Home (Held) | host |
| `hold_release` | Hosts, the host page, Home (Held) | host |
| `needs_human_ack` | Home | host, change tag |
| `kill_set` | Home | none |
| `kill_clear` | Home (Held) | none |
| `breaker_resume` | Home (Held) | none |
| `proposals_approve` | Proposals, the host page | the ticked proposals, the page's config version |
| `proposals_reject` | Proposals, the host page | the ticked proposals |
| `sign_off` | the host page, for a host not approved yet | host |
| `safety_net` | Setup, "Choose a safety net" | host, a storage or none, the inventory time shown |
| `observe_start` | Observation | host, hours: 1 to 720 |
| `observe_propose` | Observation, a host whose period has ended | host |
| `observe_propose_all` | Observation, when any period has ended | none |
| `pkg_hold_set` | Home (Needs you, Automatic), the host page: an update row | host, tree, package, length: 1, 7, 14 or 30 days |
| `pkg_hold_release` | Home and the host page (Held upstream) | host, tree, package |
| `bad_release_release` | Home and the host page (Held upstream): a bad release (decision 0082) | ecosystem (pip, npm or apt), package, version |

- **Who and why are required.** Every form has `by` and `reason`: one non-empty printable line
  of at most 200 characters each. A form without them is refused (HTTP 400, naming the field,
  never echoing it) and writes nothing. They are recorded in the ledger row and shown in the
  Held table; they are never written to a log line.
- **Same rules as the CLI.** An action is the CLI's own function: it refuses what the CLI
  refuses (shortening a pause, a kill switch already set) and writes the same row. A host that
  is not in the config is a bad request (HTTP 400), not a message. The answer is a redirect
  back to the page you were on with a one-shot message: `done: ...`, `refused: ...`, or
  `cannot tell: ...` when the state or a control could not be read.
  Nothing was written, unless the message says the action may have been recorded: then reload
  the page to see.
- **A tag the redactor would change.** A needs-human row whose tag the redactor would change
  shows only the CLI command, with no form.
- **A skipped ack form.** The CLI command shown beside it may carry a redacted tag. Run
  `autohotfix explain --config-dir C --state S --host <id>` to see the real one.
- **A locked database.** A click while the state database is locked waits at most 2 s per lock
  wait and then says "cannot tell: the state database is busy; try again"; nothing is written.
- **An unreadable proposal.** One open proposal row that cannot be read makes every page and the
  three proposal actions (approve, reject, sign-off) answer "cannot tell" until it is fixed:
  without it the board cannot vouch that its text is redacted. The control actions (kill
  set/clear, pause set/release, hold release, needs-human ack, breaker resume, package hold
  set/release, bad release release) still run, and
  their message adds " (the open proposals could not be read)". After the click the board
  redirects to a page that is still 503, so that message shows only once the pages can read the
  proposals again. Until then, confirm the action from the CLI (for example `autohotfix explain`
  or the ledger) rather than clicking again.
- **A close that fails.** If the database fails to close after an action, the outcome stays done
  or refused and " (the state database did not close cleanly)" is added.
- **A reload does not repeat an action.** The POST answers 303, so the browser reloads a page
  with a GET; the message is shown once. A repeated submit is judged again by the CLI's rules.
- **`via` on rows.** A ledger row written by the board carries `"via": "board"` beside the
  CLI's own payload fields; a CLI row has no `via`. `autohotfix pause list` shows the pause
  itself, and the ledger tells you which way it was set.
- **Proposals.** The Proposals page lists every open proposal, oldest first: id, source, host,
  path, the value as one line of JSON cut at 200 characters, the config version it was made
  against, and `ready` or `stale: <what to do>`. A host page lists that host's. An address in an
  imported host's proposal shows as `<address of <id>>`, and a secret-named key as `"<secret>"`.
  Tick one to 50 proposals, fill in who and why, and press Approve or Reject. It is the CLI's
  `proposals approve` and `reject`: `ready` is not a promise, and approve checks every rule again.
  - Approve is refused, writing nothing and leaving the proposals open, when the config moved past
    the page's version (`config is at version <M>; review the proposals again`: reload the page),
    when a proposal is stale, and for anything else the CLI refuses (an unknown id, one that is no
    longer open). If the version file was written but the database did not commit, or the
    approve failed in any other way once it had started, it says "cannot tell: the new config
    version may exist; reload the proposals page before retrying".
  - Reject writes one `proposals_rejected` row. Rejecting an imported host's `hosts[<id>]`
    proposal leaves its key installed on the host: remove it by hand with the steps in
    [Onboarding](onboarding.md) (step 4, Proposals; or run `proposals reject` on
    the CLI, which prints them).
  - A garbled choice (no box, more than 50, a field that is not `p<id>` with the value 1) is a bad
    request (HTTP 400 naming `ids`) and writes nothing.
- **Sign-off takes two clicks.** A configured host that is not approved, with no approval
  proposal open, shows Sign off on its page. It adds the `person` proposal
  `hosts[<id>].approved = true` (the rules of `proposals add`) and changes no config; approve it
  on the Proposals page to make the host approved. It is refused when the host is already
  approved or its approval proposal is already open.
- **Onboarding forms.** A host's page and Setup carry the forms of
  [Finishing onboarding from the board](#finishing-onboarding-from-the-board): each adds a
  `person` proposal (the rules of `proposals add`), or runs the CLI command's own function
  (Reboot now, Revert, Send a test alert).
- **Still CLI-only:** `proposals add` for the paths the board has no form for (a host's
  `windows.deploy`, `apt` block, `reboot_group`, a `hypervisors[<id>]` other than a new Proxmox
  connection), editing a proposal's value, config rollback, waivers (`--allow-new`,
  `--allow-major`, `--waive-age`), lane runs, config edits, and, on a machine you set up
  yourself, the board password (`board passwd`; on the appliance the claim sets it and console
  `R` resets it).
  The board never starts a run and changes a config only through an approve.

Every other request is a read: the board opens the state database read-only for pages, and
opens it for writing only inside an action.

## Hosts and Workers

Both pages are read-only: nothing on them is an action, and they show hosts by id, never an
address (decisions 0067, 0068). They are built from the host status the 5-minute sample records
(decision 0079; see [Observe](observe.md#host-status-and-workers)). If the state database cannot
be read, both answer 503 "cannot tell" instead of showing hosts that merely look not sampled.

### Hosts

`/hosts` is one row per host in the config (decision 0079 r6, amending 0068 r3):

- **Status dot**, with its reason as the tooltip and as text for screen readers. The first match
  wins:
  1. red when a row of the newest run is `needs_human`, `did_not_run`, `kill_switch` or `breaker`;
  2. grey when the host is not sampled (its worker states are then ignored);
  3. red when any worker is failed;
  4. amber when any worker is warning, a row is `needs_you`, `major` or `refused`, a
     `held_upstream` row has a known vulnerability (with or without a fixed release), or a
     reboot is required;
  5. green otherwise.

  A pause or hold is added to the reason.
- **Host** (a link to `/hosts/<id>`) and **kind**: VM, LXC or host, from `systemd-detect-virt`.
- **Update counts** from the newest run, one column per status: `apply_now`, `needs_you`,
  `needs_human`, `major`, `refused`, Held upstream (`held_upstream`), `watch` (which also
  counts `apt_watch`), `reboot_work`,
  `did_not_run`, `other` (every other status, `apt_busy` included) and `total`. Each row is
  counted in exactly one status column; a zero shows as a dash.
- **load/cores**, a **CPU** bar, a **RAM** bar with used/total, **uptime**, and the **kernel**
  with the distribution. A bar is amber from 80 % and red from 95 %. CPU is the busy share since
  the previous sample, so it shows a dash after the first sample.
- **Badges**: the apt mode (unattended-upgrades on or off); approved, watch or not approved;
  `paused until <time>`; `held`; `reboot needed`;
  `stale libraries: N` (from the newest run's stale rows).

A host that is not sampled shows a grey dot, dashes in the load, CPU, RAM, uptime and kernel
columns, and the reason under its name: `not sampled: never sampled`, `stale (last sample <age>
ago)` for a snapshot older than 15 minutes, `paused`, `held`, `no key`, `unreachable` or
`sample failed: <why>`. It never looks healthy.

`/hosts/<id>` now holds what the old table showed: the state, `paused until`, the hold and its
reason, the deploy and reboot windows with their time zone, and the `did_not_run` whys. It also
has the pause and hold forms (`pause_set`, `pause_release`, `hold_release`), the rows of the
newest run with their package hold forms, the host's Held upstream section, proposals, the onboarding forms, and a Workers table (below).

### Workers

`/workers` is in the navigation between Hosts and Observation. It judges every service and timer
the sample read on each host as ok, warning, failed, idle or not sampled (decision 0079 r3, r4):

- **failed**: the unit is `failed`, or a timer's service last ended with a result other than
  `success`;
- **warning**: 3 or more restarts in 24 h, `activating` or `reloading` in 3 or more samples in a
  row, or a timer that is overdue (when it was sampled, it was past its next run by more than its
  interval, the time from its last run to its next);
- **idle**: an enabled service that is not running and that nothing triggers;
- **ok**: anything else.

The page has:

- A **banner**, `N ok, N warning, N failed, N idle, N not sampled`, coloured by the worst state
  (failed, then not sampled, then warning, then idle, then ok), with the time of the newest good
  sample (none when no host was sampled). Hosts that were not sampled are counted as not
  sampled, never as ok.
- A filter form that is a plain GET, so each filter is also a link you can keep:
  `/workers?q=web-01` matches a host id or a unit name (case-insensitive substring; a host id
  match shows all that host's units), `/workers?problems=1` keeps only failed, warning and not
  sampled workers, and `/workers?q=nginx&problems=1` combines the two with AND.
- **One group per host**, in host id order, open when it holds a problem or the host was not
  sampled, listing its workers as **tiles**, worst first. A tile shows the unit name, its state,
  one detail line and, when above 0, its restarts in 24 h. A host that was not sampled shows its
  reason and its units as "Not sampled", without their kept states.
- **System (N)**, a closed group inside the host's group for distro plumbing (`systemd-*`,
  `cron`, `ssh`, `getty@*` and the like; the full list is in decision 0079 r3). It opens when one
  of them is failed or warning.
- **×N**: instances of a template (`vpn@wg0.service`, `vpn@wg1.service`) are one tile and one row,
  `vpn@….service ×2`, with the worst state among them; a template with one instance is shown
  as `vpn@….service`. Instance names are never stored.

Each tile links to the Workers table on that host's page, `/hosts/<id>#workers`. The table lists
the same units with state, active/sub state, since, restarts in 24 h, memory, last result, last
and next run, and the command to read the unit on the host: `journalctl -u shop.service` for a
service, `systemctl list-timers report.timer` for a timer, `systemctl list-units 'vpn@*'` for a
template (`systemctl --failed 'vpn@*'` when the template's worst state is failed). The board
never reads or shows a host's log itself; it shows only autohotfix's own job logs, on Activity. When the sample cut the unit list at 400 units, the page says
`units: truncated`. When the last sample could not read the unit list, the units shown are the
ones kept from an older sample and both pages say `units: unknown in the last sample`.

## Held upstream and Activity

**Held upstream.** Home has a Held upstream section after Automatic, and each host page has the
same section for that host: one row per blocker (another package's range, a vulnerability with
no fixed release, a package hold, or a bad release), with how it clears. Those rows never count in Needs you.
Every update row has a Package hold form, and each package hold a Release form. See
[Held upstream and package holds](holds.md).

**Activity.** `/activity`, between Observation and Runs, shows what each job (`sample`, `notify`,
`run`, `patch`) is doing now, and a merged, redacted log of the job output and the ledger events,
newest first, with source filters, 5 to 200 lines and an optional 10 second refresh. Home's last
run line links to it. See [Activity](activity.md).

## LAN access (HTTPS through nginx)

The appliance image does all of this for you: it makes the certificate, the socket directory and the nginx front on first boot, and the console shows the address and fingerprint (see [Install the appliance](../install.md)). The steps below are for a machine you set up yourself.

A person on the LAN can reach the board at `https://<appliance>/` (decision 0077). nginx
terminates TLS with a self-signed certificate the board makes, and talks to the board over a unix
socket that only nginx and the board can open. The loopback port and the SSH tunnel stay exactly
as they are, and stay the way back in.

**1. Make the certificate and note its fingerprint.**

```
autohotfix board tls-init --secrets-dir /etc/autohotfix/secrets \
    --name appliance.lan --name appliance --ip 192.0.2.5
```

- It writes `board-tls.key` (mode `0600`) and `board-tls.crt` (mode `0644`) in `--secrets-dir`,
  valid for 3650 days (`--days`). It needs `openssl`; the key never shows on the terminal.
- It prints `fingerprint SHA256:<32 hex pairs>` and the names and addresses covered. Write the
  fingerprint down: `autohotfix board tls-show --secrets-dir ...` prints it again, with the
  expiry.
- Without `--name`, the names are the hostname (and `<hostname>.local` when it has no dot).
  Without `--ip`, the addresses are this machine's IPv4 addresses (not loopback or link-local).
- List every name and address people will type. The board answers only those (any other Host is
  421). Names are plain DNS names: a wildcard (`*.lan`) or a non-ASCII name is refused, since the
  board compares the Host with each name exactly (case aside) and such a name could never match.
- An existing pair is refused (`already exists: use --replace`).

**2. Make the socket directory.** The board makes its socket there with mode `0660`, owned by
the board's user and by the directory's group. Give the directory nginx's group (`www-data` on
Debian, `nginx` on Alpine) and the setgid bit, so the socket gets that group when it is made:

```
install -d -o autohotfix -g www-data -m 2750 /run/autohotfix
```

- The board gives the socket its directory's group itself, and refuses to start (exit 2) if it
  cannot; with the setgid bit it never has to.
- The directory must exist and must not be world-writable, or `board serve` refuses (exit 2)
  before it binds anything.
- `/run` is emptied at boot: create the directory again before the board starts (for example a
  `tmpfiles.d` line `d /run/autohotfix 2750 autohotfix www-data -`).

**3. Make the nginx config, test it and reload.**

```
autohotfix board nginx-conf --secrets-dir /etc/autohotfix/secrets \
    --socket /run/autohotfix/board.sock --out /etc/nginx/conf.d/autohotfix-board.conf
nginx -t && nginx -s reload
```

- Without `--out` it prints the config; with it the file is written atomically, mode `0644`.
  The config is generated: do not edit it by hand, make it again. Make it again after every
  upgrade of autohotfix too: the per-device login throttle needs the `X-Real-IP` line a newer
  config carries (see **Logins** below).
- Port 80 only redirects to HTTPS. One `default_server` on 443 presents the board certificate
  for every request (a browser sends no server name for `https://<IP>/`), TLS 1.2 and later, and
  passes the request to the socket with its `Host` unchanged. There is no HSTS: with a
  self-signed certificate it could lock a browser out after a rotation.
- Other ports: `--https-port 8443 --http-port 8080`. The redirect then names the HTTPS port.
- nginx reads the key as root when it starts or reloads; the key stays `0600`.

**4. Serve the board on the socket as well.**

```
autohotfix board serve --config-dir /etc/autohotfix --state /var/lib/autohotfix/state.db \
    --secrets-dir /etc/autohotfix/secrets --listen 127.0.0.1 --port 8080 \
    --front-socket /run/autohotfix/board.sock
```

- It needs `board-tls.crt` in `--secrets-dir` (or in `--tls-dir`, when given) and reads the names
  and addresses from it at start.
  A missing or unreadable certificate, or one with no names, is exit 2 before anything binds.
- A stale socket at the path (left by a crash) is removed. A socket another process still serves
  on is refused, and so is any other file there. The socket is removed when `board serve` exits.
- stderr gets `board: front socket ready (<n> names)`: a count, never a name or an address.
- The loopback port still serves the tunnel, with its own rules, as before.

**5. Open it in a browser.** Browse to `https://appliance.lan/` (or the address). The browser
warns that the certificate is not trusted: it is self-signed. Open the certificate details, and
go on only if its SHA-256 fingerprint equals the one `tls-init` or `tls-show` printed.

**Credential forms.** With `--keys-dir` and `--known-hosts`, `--front-socket` turns on the Setup
forms that take a secret (the import, the Proxmox connection, discover and inventory) for HTTPS
requests only. On the tunnel they stay off unless `--import-without-tls` is also given, so
enabling the front never opens them on the loopback port.

**Logins.** The LAN and the tunnel count wrong passwords separately. On the LAN they are counted
per device (per full address, IPv4 or IPv6), as nginx passes the address to the board in `X-Real-IP`:
five wrong in 15 minutes lock that device's logins for a minute (HTTP 429 "Too many attempts"),
and the right password from any other device still logs in. The appliance's claim page is
counted the same way. nginx also allows each address 10 `POST /login` or `/claim` a minute
(a burst of 5), then answers 429. On the tunnel, five wrong in 15 minutes lock tunnel logins for
a minute, and a device on the LAN never locks them. A failed LAN login logs
`board: login failed on the front (<n> in window)`, with no address; the board keeps addresses
only as a keyed hash in memory. After upgrading an install that is not the appliance, run
`board nginx-conf` again and reload nginx: a config generated before this version sets no
`X-Real-IP`, so every LAN device lands in one shared bucket and one of them can lock the others
out (the appliance regenerates its config itself).

**Rotating the certificate.** To add a name or an address, or before the certificate expires:

```
autohotfix board tls-init --secrets-dir /etc/autohotfix/secrets --replace \
    --name appliance.lan --name appliance --ip 192.0.2.5
```

- The old pair is kept as `board-tls.key.bak.<YYYYMMDDTHHMMSSZ>` and
  `board-tls.crt.bak.<YYYYMMDDTHHMMSSZ>`, mode `0600`. It is moved only once the new pair is made.
- Then run `nginx-conf` again (its header carries the fingerprint), `nginx -t`, reload nginx, and
  restart `board serve`: nginx presents the new certificate only after the reload, and the board
  reads the names only at start.
- Browsers warn again; compare the new fingerprint.

## Importing hosts from the board

The board can import discovered hosts from Setup, including the first import on a fresh appliance
(decision 0073). It does what `autohotfix import` does, with the same rules and the same writes.

**Only over an encrypted path.** The person types a password or pastes a private key into the
form, and the loopback port serves plain HTTP. So the import is off unless `board serve` gets
`--keys-dir` and `--known-hosts`, plus `--import-without-tls` (the SSH tunnel and the HTTPS front)
or `--front-socket` (the HTTPS front only; see
[LAN access (HTTPS through nginx)](#lan-access-https-through-nginx)). Any other mix of these flags
is refused (exit 2). For the tunnel:

```
autohotfix board serve --config-dir /etc/autohotfix --state /var/lib/autohotfix/state.db \
    --secrets-dir /etc/autohotfix/secrets --listen 127.0.0.1 --port 8080 \
    --keys-dir /var/lib/autohotfix/keys --known-hosts /var/lib/autohotfix/known_hosts \
    --import-without-tls
```

`--keys-dir` and `--known-hosts` are the same ones `autohotfix import` uses.
`--import-without-tls` means: the path to the board is already encrypted. Reach the board through
an SSH tunnel to the loopback port, and browse to `http://127.0.0.1:8080`:

```
ssh -L 8080:127.0.0.1:8080 <appliance>
```

Do not use the import through any other TLS proxy in front of the loopback port; use the HTTPS
front instead. Without the flags, Setup has no import form and `POST /act/import` answers 404, and
on the tunnel the same holds when only `--front-socket` turned it on.

**The form.** It is on Setup, in the unmasked view only (`/setup?mask=1` shows none). Tick 1 to 4
discovered hosts that are not in the config yet. For each, pick the host-key fingerprint that
discovery recorded; none is picked for you. Then give one login for all of them: a user, and a
password or a pasted private key (not both). A key with a passphrase is refused: use the CLI for
it. Pick the time zone, and fill in who and why.

- The board checks every field before it connects to anything. A bad field is a bad request
  (HTTP 400, naming the field, never its value) and nothing runs.
- The password and the key are never written to a log, a page, the ledger or a message. A
  pasted key lives in a private temp file for that one request, and is removed after it.
- One setup job runs at a time. A second submit while one runs gets "another setup job is already
  running (import, connection check, discover or inventory)".
  Pause and the kill switch still work during an import.
- The import runs inside the request, and the page waits for it. A submit has a 10-minute limit:
  a host not started by then is reported "not started"; submit it again.
- If the browser times out during a long import, reload Setup: the outcome appears there.

**A fresh appliance.** After `autohotfix init` and a `discover`, there is no config version yet.
Setup and About work; every other page says "Not set up yet" and points to Setup, and every other
action is refused. The import form then has one more box to tick: "I approve the first
configuration (v1) with the hosts that import successfully". The hosts that import become config
v1, approved by the form's `by`. Once a config exists, each imported host is a `hosts[<id>]`
proposal instead: approve it on the Proposals page. Approving v1 or that proposal does not sign
the host off: it is `approved: false`, and nothing is patched on it until its sign-off, or
until you turn on its Changes during the watch.

**Host access: re-key a host, forget a host key.** Setup has a **Host access** section (unmasked
view only) when the import is on or a host is cut off. It lists each host, the address its key
line allows (or `through NAT: not checked`) and the host key types pinned for it, and, for every
imported host, the exact line to paste into its `authorized_keys` by hand (for a host cut off by
an address change, one per address the appliance has now).

- **Re-key** (`POST /act/rekey`) re-imports one configured host. Pick the host, give the login
  (password or private key, as for an import) and tick the confirmation. The board logs in as the
  host's configured user and finds the host's own line, commented `autohotfix-<id>`. It adds the
  same key for the appliance's current address, proves it with a fresh login, and only then removes
  the old line. No other line is touched. It is refused, naming the reason and changing nothing,
  when there is more than one such line, when it holds another key, when a line holds the
  appliance's key in another form (other options, another comment or a word after it), or when
  it holds a control character (a Windows line ending, for example); the refusal quotes the line
  to put there. A
  host whose line already allows the current address is left unchanged, and one that already has
  both the old and the new line (an earlier re-key that stopped) is finished: the new line is
  proven and the old one removed. When the line is missing (a rebuilt host), the re-key is
  refused with the line to paste, unless you first used Forget host key and now choose the host's
  new fingerprint in the same form: then the line is installed, like an import (the login user
  must again be root or have `sudo` with `NOPASSWD: ALL`), and the key is pinned. Each attempt
  writes a `host_rekeyed` row (with `installed` and `resumed`) or a `host_rekey_failed` row, with
  `by`, `reason` and `"via": "board"`.
- **Forget host key for `<address>`** (`POST /act/forget_host_key`) is for a host that was rebuilt,
  so its SSH host key changed and every run refuses it. It removes that address's lines from the
  board's known_hosts, all key types, and nothing else (a line shared with another host is refused).
  It writes a `host_key_forgotten` row. The next re-key or import of that host shows the new
  fingerprint that discovery recorded for you to confirm, and pins it. Run a discover first if the
  host's new key was never seen.

**Where the outcome shows.** After the import the board goes back to Setup with one message, for
example `import: 2 imported (h_1a2b3c4d, h_5e6f7a8b), 0 refused, 0 did not run, 0 failed, 0 not
started; details in the Import table on Setup`. The message holds host ids, never an address.
The Import table on Setup shows each host's row. A board row carries `by`, `reason` and
`"via": "board"`. stderr gets one line of counts, with no address, name or secret.

**Stopping the board.** `board serve` treats SIGTERM like Ctrl-C. A running import finishes the
host in progress and starts no new one; the board waits up to 120 seconds for it. On a fresh
appliance, hosts that were verified but not yet written get a `host_import_failed` row with the
steps to remove their key, and no v1 is written, as with Ctrl-C on the CLI. If the import is still
running after 120 seconds, the board exits and prints
`board: stopped while an import was running`.
A second Ctrl-C during that wait ends the board at once: it prints `board: stopped at once` and
exits with status 130.

## Discover and inventory from the board

Setup can run `discover` and `inventory` (decision 0076). Both are on under the same condition
as the import: `board serve` runs with `--keys-dir` and `--known-hosts`, plus
`--import-without-tls` or (HTTPS front only) `--front-socket`. Without them Setup has neither
form and `POST /act/discover` and `POST /act/inventory` answer 404. Both forms are in the
unmasked view only; `/setup?mask=1` says "unmask to scan" and "unmask to run inventory". Each
does what the CLI subcommand does and writes the same rows, plus one `board_discover` or
`board_inventory` row with `by`, `reason`, `"via": "board"` and counts (never an address or a
range).

**Discover.** It runs before any config exists, so it works on a fresh appliance. Type up to 4
IPv4 ranges in CIDR form, one per line, and/or tick "also scan this appliance's own subnets";
fill in who and why and press Scan. A bad range, more than 4 lines, neither a range nor the box,
or more than 4096 addresses in the typed ranges is a bad request (HTTP 400 naming `cidr`; the
last says `cidr: more than 4096 addresses`) and nothing is probed. An address in both a typed
range and an own subnet is scanned once. The message is `discover: <n> addresses scanned, <k>
with SSH; see the Discover table`; the addresses are in the Discover table only.

**Inventory.** It needs a config version (on a fresh appliance, import first). The Inventory
section has one box per host, all ticked: the config's hosts, then hosts that are only in an
open `hosts[<id>]` proposal, marked "(proposed)". Untick what you want to skip, fill in who and
why and press "Run inventory". It reads the hosts and writes proposals, never config: approve
them on the Proposals page. The message is `inventory: <p> passed, <d> did not run, <n> not
started (<ids>); approve the proposals on Proposals`. A host with no key file, or a Proxmox
token that cannot be read, is that host's `did not run` or note, as on the CLI; the others
still run.

**Limits and stopping.**
- Discover, inventory, the import and the Proxmox connection check share one lock: a second
  submit while one runs gets "another setup job is already running (import, connection check,
  discover or inventory)".
- Both run inside the request, and the page waits. A submit has a 10-minute limit. Inventory
  then starts no new host: those not started are listed as "not started" with no ledger row;
  untick the hosts that finished and submit again. Discover stops scanning host keys: each SSH
  host whose key scan was skipped says "key scan not run: the board stopped or hit its 10-minute
  limit; scan again", and the message adds `<s> key scans skipped; scan again`.
- Stopping the board (Ctrl-C or SIGTERM) works the same way: inventory finishes the host in
  progress and starts no new one; the board waits up to 120 seconds. The first pass of a
  discover, the SSH probe of every address, cannot be interrupted. A small scan ends well within
  the wait, but one of thousands of addresses that do not answer can outlast it: the board then
  exits and prints `board: stopped while an import was running` (the same line for every setup
  job).

## Adding a Proxmox connection from the board

Setup can add a Proxmox connection (decision 0074). It is on under the same condition as the
import: `board serve` runs with `--keys-dir` and `--known-hosts`, plus `--import-without-tls` or
(HTTPS front only) `--front-socket`. The form is in the unmasked view of Setup, once a config
version exists (on a fresh appliance, import a host first). Without the flags there is no form
and both actions answer 404. Reach the board through the SSH tunnel described above or the HTTPS
front: you type the token secret into the page.

**Before you start.** Create an API token in Proxmox with the role from "Least-privilege
accounts" under [Hypervisor kinds](safety-nets.md#hypervisor-kinds): `VM.Audit`, `VM.Snapshot`,
`VM.Snapshot.Rollback`, `VM.Backup` and `VM.PowerMgmt` on the managed guests, `Datastore.Audit`
and `Datastore.AllocateSpace` on the named storages only, and `Sys.Audit`. Note the token id, in
the form `user@realm!tokenname` (for example `autohotfix@pve!board`), and its secret.

**Step 1: read the certificate.** Type the URL (`https://pve1.example:8006`; any port) and press
"Read certificate". The board opens one TLS connection, takes the SHA-256 of the certificate the
server presents, and closes it without sending a request. The fingerprint is shown in uppercase
colon-hex. A URL that cannot be read gives one fixed message, "could not read a certificate from
that URL", whatever the cause.

**Step 2: confirm it and add.** Compare the fingerprint with the one Proxmox shows in its web UI:
Datacenter, then the node, then System, then Certificates (the "Fingerprint" of the certificate
in use). Tick "This matches the fingerprint Proxmox shows", or paste the fingerprint into the other
box (colons are optional). Then fill in the connection id, the token id, the token secret, and who
and why, and press Add. The board connects pinned to that fingerprint (a mismatch sends nothing),
checks the token against the API within 90 seconds, and lists the nodes' storages. Only then does
it write the secret to `proxmox-<id>.token` in `--secrets-dir` (mode `0600`, exactly the secret)
and record a `hypervisors[<id>]` proposal. The secret is not in the proposal, the ledger, a log, a
page or a message, and a failed submit never refills the field.

**Then approve it.** The proposal is not live yet. Approve it on Proposals, as for any other
config change. After that, `autohotfix inventory` (or Run inventory on Setup) proposes the guest
blocks (the `hypervisor` entry of each host); approve those the same way. The Hypervisors table on
Setup lists the connection as "proposed" until then.

**Same user, same directory.** `run`, `inventory` and `reboot` must use the same `--secrets-dir`
as `board serve`, and run as the same user. The directory must be a real directory (not a
symlink) owned by that user with mode `0700`; otherwise the board refuses before it connects,
and the engine refuses the token file (see [`--secrets-dir`](safety-nets.md#--secrets-dir) and "Which user"
under [Board](#board)).

Only Proxmox can be added this way. VMware and Hyper-V connections, and changing or removing a
connection or its token, stay on the CLI.

## Finishing onboarding from the board

The appliance has no CLI, so the board carries every onboarding step that only a person chooses.
Each form needs who and why, like every board action; a bad field is refused (HTTP 400 naming
the field, never its value) and writes nothing. The proposal forms change no config: approve
their proposals on the Proposals page.

- **Units** (a host's page). For each unit in the config: pickup (restart, reload, drain with
  seconds, graceful with a command, or never), precheck and one health check (URL and expected
  status), or remove the health check. Empty fields keep the configured value, and the
  configured command or URL is never put back into the form, so a precheck cannot be cleared
  from the board (propose `true` to disable it). The seconds-or-command field is for drain and
  graceful only; it is refused with any other pickup. A restart or drain needs a
  precheck (decision 0016): a unit inventory proposed with `restart` and no precheck is
  completed here. A unit that is only in an open inventory proposal has no form yet: approve
  that proposal first.
- **Reboot** (a host's page). `reboot` (allowed, ask, never) and the reboot window
  (`02:00-04:00`, several separated by commas, or `none`); the window proposal keeps the host's
  deploy window and time zone. **Reboot now** is `autohotfix reboot` for that host: refused at
  once for a host that is not approved, has `reboot: never`, or is outside its reboot window
  without "outside the reboot window: yes". It then runs in the background (a reboot can take
  up to 15 minutes to come back); the result replaces the message and is in the host's rows,
  with who, why and `via: board`. Like every reboot it needs the appliance's own `/etc/machine-id`
  (the self-guard, [Reboots](reboots.md)); the appliance release that ships this button has one.
  The kill switch, a hold and a second click while one runs (the host lock) run nothing.
- **Changes during the watch** (a host's page). Turn `low_risk_during_watch` on or off
  ([Watch mode](watch-mode.md)).
- **Snapshots** (a host's page). Each snapshot `revert show` accepts, with what reverting loses
  (everything written on the host since the snapshot). **Revert** is `revert apply`: type the
  snapshot name to confirm; choose "the host does not answer over SSH: yes" only when it does
  not (the guest is always re-read first). The host is held before the revert starts; release
  the hold once you have checked it. Runs in the background, like Reboot now.
- **Alert channels** (Setup). The configured channels with their secret state (stored, missing,
  not needed), Send a test alert (`notify test`) and Remove (a `global.notify` proposal without
  it). Add or replace a channel by name: ntfy, webhook or email with the fields
  [Alerts](alerts.md) lists, and its secret (the token for `auth: yes`, the SMTP password for a
  user). The channel is a `global.notify` proposal; the secret is stored at once as
  `notify-<name>.secret` (mode 0600) in the secrets directory, never shown again and never in the
  proposal, the ledger or the log. Re-entering only the secret of a configured channel, with its
  settings unchanged, replaces it and needs no proposal. A secret together with a change of a
  configured channel is refused: the file is read at send time, so it would reach the old
  receiver before approval. Leave the secret empty, approve the change, then enter the new
  secret (or use a new name). A change that keeps the stored secret (the secret left empty)
  says so: after approval that secret goes to the new settings, so when the receiver changes,
  enter its secret right after approval, or better, add the new receiver under a new name. A
  name that is not configured always needs its own secret: a file left by a removed or rejected
  channel of that name stays in the secrets directory but is never reused. A name that differs
  from a configured one only in case is refused. One `notify_channel_set` row records who, why, the proposal and
  whether the secret was written.

Reboot now, Revert and the channel form need the board's credential forms (its HTTPS front, as
Import). Their buttons do not show without them.

## Choosing a safety net

Setup lists each host whose guest cannot be snapshotted (for example a disk on a storage type
that has no snapshots) and that has no `hypervisor` block and no open proposal for one, under
"Choose a safety net" in the Hypervisors section (decision 0075). Per host it shows the guest,
the reason and one radio per backup storage on the guest's node, with the free space and the
space a backup needs, plus "none (no safety net)". Nothing is preselected. Storages that hold no
backups are not listed at all. A listed storage that cannot be used (not active, a field that
cannot be read, or named `none`) is shown disabled with its reason; one with less free space than
needed says "not enough free space now" and stays selectable. Fill in who and why and press
"Propose".

The list is as fresh as the last `autohotfix inventory` run: Setup makes no live call, so run
inventory again (on the CLI, or use the board) to refresh it. A host whose address changed since
that run, or whose Proxmox connection was removed, is not listed until inventory runs again; if
inventory ran again after you opened Setup, the pick is refused with "reload Setup". The engine
re-checks free space before each backup, so a choice that looked fine can still be refused later.
The choice is only a proposal: approve it on Proposals, as for any other config change. The
masked view (`/setup?mask=1`) lists the hosts but shows no form ("unmask to choose"). Only
Proxmox guests are listed.
