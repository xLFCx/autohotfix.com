# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Find services still running deleted copies of upgraded libraries (decision 0037).

One fixed read-only command runs as the SSH user. The snippet takes no values from
the caller (decision 0043) and ends with ``END <count>``: no END line, or a count that
disagrees with the lines before it, means the probe did not run (decision 0021).
"""

from __future__ import annotations

from dataclasses import dataclass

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
for d in /proc/[0-9]*; do
  [ -r "$d/maps" ] || continue
  pid=${d#/proc/}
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
  done < "$d/maps" 2>/dev/null
done
printf 'END %s\n' "$n"
"""

_TIMEOUT = 60.0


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
        res = runner.run(["sh", "-c", SNIPPET], timeout=_TIMEOUT)
    except TargetUnreachable as e:
        raise StaleProbeFailed("unreachable") from e
    if res.timed_out:
        raise StaleProbeFailed("timed out")
    if res.overflow:
        raise StaleProbeFailed("output larger than the cap")
    if res.rc != 0:
        raise StaleProbeFailed(f"rc {res.rc}")
    lines = res.stdout.decode("utf-8", "replace").splitlines()
    if not lines or not lines[-1].startswith("END "):
        raise StaleProbeFailed("no END line")
    try:
        count = int(lines[-1][4:])
    except ValueError:
        raise StaleProbeFailed("malformed END line") from None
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
