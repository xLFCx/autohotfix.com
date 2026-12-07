# Activity

The board's Activity page shows what each autohotfix job is doing now, and what the jobs and the
recorded events said, newest first (decision 0081).

![The Activity page: what each job is doing now, then the merged log of jobs and recorded events](../images/board-activity.png)

`/activity` is in the navigation between Observation and Runs. It is a plain page with no script,
like every other board page. Each run and its rows stay on the Runs page; Activity links into it.
It shows only autohotfix's own jobs and its own ledger, never the appliance's system log and
never a log of your hosts.

## Now

One row per job: `sample`, `notify`, `run` and `patch`.

- **now**: `running` (since when), `idle`, or `waiting` (no config yet, so the job has nothing to
  do). A job that was killed before it wrote a result reads `ended without a result`, never
  `running`: it is a did-not-run (decision 0021). A job whose files cannot be read reads
  `cannot tell`, with the file named.
- **last result** and **at**: the outcome and time from the job's status file, a did-not-run in its
  own words.
- **next run**: the next start of the fixed schedule, in UTC: `sample` every 5 minutes, `notify`
  every 15, `run` at :07, :22, :37 and :52, `patch` at 03:40 (see
  [What the appliance runs by itself](../install.md#what-the-appliance-runs-by-itself)).
- **detail**: while `run` runs, the host it is working on and its lane, for example
  `host web1, lane pip since <time>`.

On an install that is not the appliance image there are no appliance jobs: Now is one sentence
saying so, and the log shows recorded events only.

## Log

The log merges five sources, newest first:

- `run`, `sample`, `notify` and `patch`: what each job wrote. Each run of a job is one entry: a
  header line, then its output in the order it was written. `run` writes its error output and one
  summary line (`summary outcome=… rows=… apply_now=…`), never its full JSON.
- `events`: the ledger, one line per row: approvals, pauses and holds, package holds, bad releases, the kill
  switch, the breaker, changes, reboots, alerts sent, each with who and why where the row has
  them. A line about a run links to `/runs/<n>`; a line about a host links to `/hosts/<id>`.

Each source is a link that turns it on or off. **Lines** picks how many lines to show: 5, 10, 25,
50, 100 or 200; the default is 25, and any other value is 25. **Refresh every 10 s** adds
`?follow=1` and reloads the page every 10 seconds; **Stop** turns it off. Every choice is in the
address, so a view can be kept as a link, for example `/activity?lines=100&src=run&follow=1`.

**Redaction.** Every line passes through the same redaction as every other board page: a host
address becomes `<address of web1>`, and the appliance's own directories become `<state-dir>`,
`<keys-dir>` and the like (see [Board](board.md)). No secret or key material is shown.

**A source that cannot be read.** It is named above the log, `cannot read <source>: <error type>`,
and the other sources still show. An unreadable log is never shown as an empty one
(decision 0021). When the chosen sources have no lines yet, the page says
`no lines in the chosen sources yet`.

## Where the job logs are

On the appliance each job keeps its own log on the data disk:

| Job | Log | Owner |
|---|---|---|
| `sample`, `notify`, `run` | `/var/lib/autohotfix/appliance/log/<job>.log` | the board user |
| `patch` | `/var/lib/autohotfix/appliance-root/patch.log` | root, group autohotfix, mode 0640 |

- Each run of a job adds a header line,
  `<ended> <job> <outcome> rc=<rc> started <started>`, which ends ` reason=<reason>` for a
  did-not-run, then its output lines, each starting `<ended> <job>`.
- A log is capped at 256 KiB. When a run would pass the cap, the log is first renamed to
  `<name>.1`, replacing the older one, so at most two files are kept per job.
- An output line longer than 2000 characters is cut and ends ` …(cut)`. Control characters are
  shown as `?`.
- While a job runs it keeps a running marker beside its status file (`running-<job>.json`;
  `running-patch.json` for `patch`), and `run` keeps `progress-run.json` with its host and lane.
  The board only reads these files; `patch` is root's, and the board never gains root access.
- A log that cannot be written does not stop the job: the job's status says `not written` with
  the error type.
