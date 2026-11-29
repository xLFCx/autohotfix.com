# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Access-log line counter past a cursor (decision 0056 r4).

Only ``<inode> <size> <count> <basename>`` lines leave the target; no log text does.
The cursors reach the script on stdin as data (0043) and are compared as strings.
"""

from __future__ import annotations

import re

from autohotfix.inventory.probes import Section, fail
from autohotfix.target.runner import Runner, TargetUnreachable

_TIMEOUT = 20.0  # 0056 r8
_BAD = re.compile(r"! ([A-Za-z0-9._-]{1,128})")
_LINE = re.compile(r"(\d+) (\d+) (\d+|-) ([A-Za-z0-9._-]{1,128})")

SCRIPT = (
    r"""
root=$1
cur=$(cat)
seen=" "
n=0
for f in "$root"/var/log/apache2/*access*.log "$root"/var/log/nginx/*access*.log; do
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  b=${f##*/}
  case "$b" in *[!A-Za-z0-9._-]*) continue ;; esac
  [ "${#b}" -le 128 ] || continue
  case "$seen" in *" $b "*) continue ;; esac
  seen="$seen$b "
  [ "$n" -lt 64 ] || break
  n=$((n+1))
  st=$(stat -c '%i %s' "$f") || continue
  ino=${st% *}
  size=${st#* }
  ci=
  off=
  while read -r i o name; do
    if [ "$name" = "$b" ]; then
      case "$i$o" in ''|*[!0-9]*) ;; *) ci=$i; off=$o ;; esac
      break
    fi
  done <<EOC
$cur
EOC
  if [ -z "$ci" ]; then
    echo "$ino $size - $b"
    continue
  fi
  if [ "$ci" != "$ino" ] || [ "$size" -lt "$off" ]; then
    off=0
  fi
  res=$( { { tail -c +$((off+1)) "$f"; echo "rc=$?" >&3; } | head -c $((size-off)) | """
    r"""{ echo "c=$(wc -l)" >&3; } ; } 3>&1 ) || res=
  nrc=$(printf '%s\n' "$res" | grep -c '^rc=[0-9][0-9]*$')
  ncc=$(printf '%s\n' "$res" | grep -c '^c=[0-9][0-9]*$')
  rc=$(printf '%s\n' "$res" | sed -n 's/^rc=\([0-9][0-9]*\)$/\1/p')
  c=$(printf '%s\n' "$res" | sed -n 's/^c=\([0-9][0-9]*\)$/\1/p')
  case "$nrc:$ncc:$rc" in
    1:1:0|1:1:141) echo "$ino $size $((c+0)) $b" ;;
    *) echo "! $b" ;;
  esac
done
"""
)


def count(
    runner: Runner, cursors: dict[str, tuple[int, int]]
) -> tuple[Section, dict[str, tuple[int, int]]]:
    """New lines per access log since ``cursors``, and the cursors to store next.

    On a failed section the returned cursors are ``{}`` and no file's position is known:
    ``observe.sample`` then clears the stored cursors (Ruling H), so the next good read
    counts nothing rather than a long interval in one sample.
    """
    stdin = "".join(f"{i} {o} {name}\n" for name, (i, o) in cursors.items())
    try:
        res = runner.run(["sh", "-c", SCRIPT, "sh"], input=stdin.encode(), timeout=_TIMEOUT)
    except TargetUnreachable:
        return fail("access logs: unreachable"), {}
    if res.timed_out:
        return fail("access logs: timed out"), {}
    if res.overflow:
        return fail("access logs: output larger than the cap"), {}
    if res.rc != 0:
        return fail(f"access logs: rc {res.rc}"), {}
    counts: dict[str, int] = {}
    new: dict[str, tuple[int, int]] = {}
    for line in res.stdout.decode("utf-8", "replace").splitlines():
        bad = _BAD.fullmatch(line)
        if bad is not None:
            return fail(f"access log unreadable: {bad.group(1)}"), {}
        m = _LINE.fullmatch(line)
        if m is None:
            return fail("access logs: unparseable output"), {}
        ino, size, num, name = m.groups()
        new[name] = (int(ino), int(size))
        if num != "-":
            counts[name] = int(num)
    return Section(True, counts), new
