# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Find services still running deleted copies of upgraded libraries (decision 0037).

One fixed read-only command runs as the SSH user. The snippet takes no values from
the caller (decision 0043) and ends with ``END <hits> SCANNED <n> READ <m> PID1 <0|1>``: no END
line, or a hit count that disagrees with the lines before it, means the probe did not run (decision
0021).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from autohotfix.target.reread import run_read
from autohotfix.target.runner import Runner, TargetUnreachable

# POSIX sh (dash). Fields 1-5 of a maps line are fixed; the rest is the path, spaces kept.
SNIPPET = r"""
n=0
nl='
'
unit_of() {
  set -f
  while IFS= read -r l; do
    p=${l#*:*:}
    IFS=/
    for e in $p; do case $e in *.service) u=$e;; esac; done
    IFS=
  done < "$1/cgroup"
  printf '%s' "${u:--}"
}
scanned=0
nread=0
pid1=0
{
for d in /proc/[0-9]*; do
  scanned=$((scanned + 1))
  pid=${d#/proc/}
  { : ; } < "$d/maps" || continue
  nread=$((nread + 1))
  [ "$pid" = 1 ] && pid1=1
  comm=-
  [ -r "$d/comm" ] && IFS= read -r comm < "$d/comm"
  u=
  unit=$( [ -r "$d/cgroup" ] && unit_of "$d" )
  [ -n "$unit" ] || unit=-
  seen=$nl
  while read -r a b c e f rest; do
    case $rest in *" (deleted)") ;; *) continue;; esac
    path=${rest% (deleted)}
    case $path in /usr/lib/*|/lib/*|/usr/lib64/*|/lib64/*) ;; *) continue;; esac
    case $seen in *"$nl$path$nl"*) continue;; esac
    seen=$seen$path$nl
    printf '%s\t%s\t%s\t%s\n' "$pid" "$comm" "$unit" "$path"
    n=$((n + 1))
  done < "$d/maps"
done
printf 'END %s SCANNED %s READ %s PID1 %s\n' "$n" "$scanned" "$nread" "$pid1"
} 2>/dev/null
"""

_TIMEOUT = 60.0
_END_RE = re.compile(r"END (\d+) SCANNED (\d+) READ (\d+) PID1 ([01])")


class StaleProbeFailed(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class StaleScan:
    # unit name -> sorted deleted library paths
    units: dict[str, tuple[str, ...]]
    # (pid, comm) of processes holding deleted libraries with no .service unit
    orphans: tuple[tuple[int, str], ...]


def stale_units(runner: Runner) -> StaleScan:
    try:
        res = run_read(runner, ["sh", "-c", SNIPPET], timeout=_TIMEOUT)
    except TargetUnreachable as e:
        raise StaleProbeFailed("unreachable") from e
    if res.timed_out:
        raise StaleProbeFailed("timed out")
    if res.overflow:
        raise StaleProbeFailed("output larger than the cap")
    if res.rc != 0:
        raise StaleProbeFailed(f"rc {res.rc}")
    lines = res.stdout.decode("utf-8", "replace").splitlines()
    m = _END_RE.fullmatch(lines[-1]) if lines else None
    if m is None:
        raise StaleProbeFailed("no well-formed END line")
    count, scanned, nread, pid1 = (int(g) for g in m.groups())
    if scanned < 1:
        raise StaleProbeFailed("found no processes under /proc")
    if nread < 1:
        raise StaleProbeFailed("could not read any process maps: is the SSH user root?")
    if pid1 != 1:
        raise StaleProbeFailed("could not read pid 1's maps: is the SSH user root?")
    body = lines[:-1]
    if count != len(body):
        raise StaleProbeFailed(f"END {count} but {len(body)} lines")
    paths: dict[str, set[str]] = {}
    orphans: dict[int, str] = {}
    for line in body:
        parts = line.split("\t", 3)
        if len(parts) != 4 or not parts[0].isdigit() or not parts[3].startswith("/"):
            raise StaleProbeFailed("malformed line")
        pid, comm, unit, path = int(parts[0]), parts[1], parts[2], parts[3]
        if unit == "-":
            orphans[pid] = comm
        else:
            paths.setdefault(unit, set()).add(path)
    return StaleScan(
        units={u: tuple(sorted(p)) for u, p in sorted(paths.items())},
        orphans=tuple(sorted(orphans.items())),
    )
