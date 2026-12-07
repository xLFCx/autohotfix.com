# Alerts

`autohotfix notify send` tells a person when something needs them: a needs-human result,
a hold, the breaker, the kill switch, a host that cannot be reached, runs that stopped, a
vulnerability with no fixed release or whose fix a package hold or a pin keeps out, or an alert source that cannot be read. An OSV (vulnerability database) outage is ONE alert,
`vulnerability_lookup` (default priority): it opens when either of the two newest run
summaries has a row whose why starts `vulnerability lookup failed`, clears when the newest two
have none, and is not repeated per host (`did_not_run/<host>` ignores those rows; a tree that
could not be read keeps its host alert). Alerts are derived from the ledger on every pass;
only what a channel accepted is recorded.

Upgrading during an OSV outage: on the first notify pass after the upgrade, each
`did_not_run/<host>` alert that was open only because of `vulnerability lookup failed` rows
sends RECOVERED once (those rows no longer count for the host), and a single
`vulnerability_lookup` alert opens in their place. Nothing else changes.

apt adds two alert sources and one event (decision 0080). `apt_security/<host>` is open while a
security update is pending (installed by nobody yet; held, kept-back and phased ones included,
updates excluded by `apt.exclude` or `apt.origins_off` not alerted and not counted); its
priority is `high`, or `urgent` when a priority package is listed (ntfy priority 5, webhook
value `urgent`, email header `Importance: high`). `apt_unoffered/<host>` (high) is open while a
vulnerability has a fix the host's apt sources do not offer. Both repeat every 23 h and send
RECOVERED. When a host's newest completed apt plan is more than 7 days old, both are held back: not
alerted and not recovered. A `notice` event
(`apt mode <host>: unattended-upgrades is now on|off`) is sent once
and never repeated or recovered; only changes of the last 7 days, for hosts in the config, are
sent. A busy dpkg (`apt_busy`) is not counted by `did_not_run/<host>`
until it is the second in a row or the third in 24 h.

pip and npm add one source (decision 0081). `vuln_unfixed/<host>` (high) is open while a row of
the host in the newest run summary carries a vulnerability with no fixed release (its `unfixed`
list is not empty), whatever the row's status, or a `held_upstream` row carries one whose fix a
package hold or a pin keeps out: a package hold never silences it. Its body lists
`<tree> <package>: <ids>`, with `(fix held back: <blocker>)` after a held fix. It repeats every 23 h and sends RECOVERED at the first run in which no
row of the host carries one (the fix is no longer held back, or a fixed release turned the row
into an update), before anything is installed; a failed install is then its own alert. Only after a run that read every enabled pip and npm tree of the host: a host
that was paused, held, busy or did not run, no run summary, or one older than 7 days, is held
back (neither alerted again nor recovered), and so is a host whose only vulnerable row did not
run. A host with no enabled pip or npm tree has no
`vuln_unfixed` alert. With the vulnerability check off, no tree counts as read. A failed lookup
is `vulnerability_lookup`, never a recovery. A package held back by another package's range
(`held_upstream`, see [Held upstream and package holds](holds.md)) with no vulnerability raises
no alert.

Channels live in `global.notify`; the name is the channel's identity (a renamed channel is
a new one and gets the open alerts again, a removed one gets nothing more):

```json
"global": {
  "notify": [
    {"name": "ops-ntfy", "kind": "ntfy", "url": "https://ntfy.example/", "topic": "alerts",
     "auth": true},
    {"name": "ops-hook", "kind": "webhook", "url": "https://hooks.example/in"},
    {"name": "ops-mail", "kind": "email", "smtp_host": "mail.example", "port": 587,
     "tls": "starttls", "user": "autohotfix", "from": "autohotfix@mail.example",
     "to": ["ops@mail.example"]}
  ]
}
```

- `auth: true` (ntfy, webhook) needs an `https` url and sends the token as a Bearer header;
  an email `user` logs in over `tls` or `starttls` (never `none`). The token or password is
  the file `<secrets_dir>/notify-<name>.secret` (mode `0600`, read at send time, never in
  the config, the ledger or the output). Without `--secrets-dir`, a send on such a channel
  fails with a reason naming the needed `notify-<name>.secret` file and saying that no
  secrets directory was given, and is tried again next pass. Channel names are unique
  ignoring case, since they name the secret file.
- `tls_fingerprint` (ntfy, webhook) pins the server certificate instead of the CA check; it
  needs an `https` url.
- An ntfy `url` is the server's base URL: the message is JSON-published by a POST to it with
  the topic in the body (a url with a path, such as a proxy prefix, is posted to that path).
- A redirect is never followed. An email counts as accepted only when EVERY recipient
  accepted it: a partial refusal is a failure and the message is sent again next pass, so
  the recipients that accepted it get it again.

Run `notify send` every 15 minutes, on its own schedule, separate from `run`:

```sh
autohotfix notify send --config-dir C --state S --secrets-dir D
```

An open alert is sent once, then again at most every 23 h while it stays open; when it
clears, each channel that got it receives `<title>: RECOVERED`. An alert that opens and
clears between two passes sends nothing. An alert whose source cannot be read on a pass is
not cleared: that pass sends `cannot read alert source` instead, and no RECOVERED for any
alert of that source until it is read again (a hold reported inside an open needs-human
alert is not cleared either). A send the channel accepted but that could not be recorded
is reported failed and sent again next pass. An alert that can never be delivered fails
on every pass (exit 1) and keeps taking one of that channel's 20 slots.
An email that some recipients refused counts as sent to the ones that took it: that pass
lists it under `failed` with the refused addresses (exit 1) and `notify status` shows them,
but the others get the alert again only at the 23 h repeat, not every pass.
At most 20 sends per channel per pass; the rest are `deferred` and go out on the next
pass. One pass runs at a time: a pass that finds
another running does not wait and is did-not-run.

Stdout is one JSON object:

```json
{"deferred": [],
 "failed": [{"channel": "ops-hook", "event": "alert", "key": "kill_switch", "why": "http 503"}],
 "outcome": "failed", "reason": "1 of 2 sends failed",
 "sent": [{"channel": "ops-ntfy", "event": "alert", "key": "kill_switch",
           "title": "autohotfix: kill switch set"}]}
```

Exit 0 when every due send was accepted (or nothing was due, or no channel is configured:
reason "no channels configured: nothing alerts"), 1 when any send failed, 2 when the pass
did not run (a state DB not paired with the config dir, a config that does not load, the
notify lock busy).

`autohotfix notify test --config-dir C --state S --secrets-dir D --channel ops-ntfy` sends
one test message and records it (exit 0 accepted, 1 not, 2 for an unknown channel). On the
appliance, add channels, their secrets and the test from the board's Setup page (see
[Finishing onboarding from the board](board.md#finishing-onboarding-from-the-board)).
`autohotfix notify status --config-dir C --state S` is read-only: the open alerts with
their `since`, and per channel the last accepted send per alert.
