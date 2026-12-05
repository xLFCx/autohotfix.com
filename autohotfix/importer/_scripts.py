# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The constant ``sh -c`` texts of ``install`` (decision 0043): ``$1`` is the user, the
authorized_keys line (for ``INSPECT_SCRIPT``, ``<autohotfix-<id> comment> <key base64>``) arrives
on stdin.
See ``install`` for what they guarantee.

Exit 0 ends with one marker line on stdout; exit 3 is a refusal BEFORE any change (a fixed
``autohotfix-refused: <code>`` on stderr); exit 4 is a failure (``autohotfix-failed: <code>``)
after which authorized_keys may have changed.
"""

from __future__ import annotations

_COMMON = r"""set -u
export LC_ALL=C
umask 077
refuse() { printf 'autohotfix-refused: %s\n' "$1" >&2; exit 3; }
fail() { printf 'autohotfix-failed: %s\n' "$1" >&2; exit 4; }
u=$1
line=$(cat) || fail stdin
case $line in ''|*'
'*) refuse bad-line ;; esac
[ "$(id -un)" = "$u" ] || refuse not-the-user
me=$(id -u) || fail id
pw=$(getent passwd -- "$u") || refuse no-user
h=$(printf '%s\n' "$pw" | cut -d: -f6)
case $h in /*) ;; *) refuse bad-home ;; esac
[ -d "$h" ] || refuse bad-home
d=$h/.ssh
f=$d/authorized_keys
[ ! -L "$d" ] || refuse dir-symlink
if [ -e "$d" ]; then
  [ -d "$d" ] || refuse dir-not-dir
  [ "$(stat -c %u -- "$d")" = "$me" ] || refuse dir-owner
fi
[ ! -L "$f" ] || refuse file-symlink
if [ -e "$f" ]; then
  [ -f "$f" ] || refuse file-not-regular
  [ "$(stat -c %u -- "$f")" = "$me" ] || refuse file-owner
fi
lastbyte() { tail -c 1 -- "$1" | od -An -tx1 | tr -d ' \n'; }
"""
ADD_SCRIPT = (
    _COMMON
    + r"""if [ -e "$f" ]; then
  grep -aqxF -e "$line" -- "$f"; rc=$?
  [ "$rc" -ne 0 ] || { echo 'autohotfix-install: present'; exit 0; }
  [ "$rc" -eq 1 ] || fail grep
  b=$f.bak.$(date +%Y%m%d)-autohotfix
  if [ ! -e "$b" ] && [ ! -L "$b" ]; then
    bt=$(mktemp -- "$d/.authorized_keys.bak.autohotfix.XXXXXX") || fail backup
    if ! { cat -- "$f" > "$bt" && chmod --reference="$f" -- "$bt" && touch -r "$f" -- "$bt"; }
    then rm -f -- "$bt"; fail backup
    fi
    mv -n -- "$bt" "$b"
    if [ -e "$bt" ] || [ -L "$bt" ]; then
      rm -f -- "$bt"
      if [ -e "$b" ] || [ -L "$b" ]; then refuse backup-appeared; fi
      fail backup
    fi
  fi
  made=0
else
  [ -e "$d" ] || mkdir -m 700 -- "$d" || fail mkdir
  (set -C; : > "$f") || fail create
  chmod 600 -- "$f" || { rm -f -- "$f"; fail chmod; }
  made=1
fi
size=$(stat -c %s -- "$f") || fail stat
nl=
if [ "$size" -gt 0 ] && [ "$(lastbyte "$f")" != 0a ]; then nl=y; fi
if ! { [ -z "$nl" ] || printf '\n'; printf '%s\n' "$line"; } | tee -a -- "$f" > /dev/null; then
  if [ "$made" = 1 ]; then rm -f -- "$f" || fail append-undo
  else truncate -s "$size" -- "$f" || fail append-undo
  fi
  fail append
fi
grep -aqxF -e "$line" -- "$f" || fail not-added
echo 'autohotfix-install: added'
"""
)
# The remove proves before its mv that it dropped ONLY our lines:
# - size: `grep -av` prints the lines it keeps, each with a newline (a kept unterminated
#   last line gets one, which is cut off again). If its byte size is exactly the file's
#   size minus the n removed lines (n = `grep -ac`, each len(line)+1 bytes, our
#   unterminated last line len(line)), and the newline count matches, no line can be
#   MISSING -- but only on the assumption that grep's output is an in-order subsequence of
#   its input lines (grep -v's contract): a grep that reordered would pass this check.
# - position, so that assumption is not needed: `sed` deletes exactly the line numbers
#   `grep -anxF` reported, and its output must `cmp` equal to grep's. Two tools that
#   select lines differently (number vs content) must agree byte for byte.
# - the file itself: its size, mtime and inode are read before the first grep and again
#   just before the mv; a concurrent writer (whose line the mv would lose) refuses.
# Any mismatch removes the temp files and refuses: authorized_keys is untouched.
REMOVE_SCRIPT = (
    _COMMON
    + r"""[ -e "$f" ] || { echo 'autohotfix-remove: absent'; exit 0; }
st0=$(stat -c '%s %y %i' -- "$f") || fail stat
n=$(grep -acxF -e "$line" -- "$f"); rc=$?
[ "$rc" -ne 1 ] || { echo 'autohotfix-remove: absent'; exit 0; }
[ "$rc" -eq 0 ] || fail grep
size=$(stat -c %s -- "$f") || fail stat
lines=$(wc -l < "$f") || fail wc
open=0
lastours=0
if [ "$size" -gt 0 ] && [ "$(lastbyte "$f")" != 0a ]; then
  open=1
  [ "$(tail -n 1 -- "$f" | grep -acxF -e "$line")" != 1 ] || lastours=1
fi
t=$(mktemp -- "$d/.authorized_keys.autohotfix.XXXXXX") || fail mktemp
grep -avxF -e "$line" -- "$f" > "$t"; rc=$?
[ "$rc" -le 1 ] || { rm -f -- "$t"; fail grep; }
if [ "$open" = 1 ] && [ "$lastours" = 0 ]; then
  truncate -s -1 -- "$t" || { rm -f -- "$t"; fail truncate; }
fi
want=$((size - n * (${#line} + 1) + lastours))
want_lines=$((lines - n + lastours))
got=$(stat -c %s -- "$t") || { rm -f -- "$t"; fail stat; }
got_lines=$(wc -l < "$t") || { rm -f -- "$t"; fail wc; }
left=$(grep -acxF -e "$line" -- "$t")
nums=$(grep -anxF -e "$line" -- "$f" | cut -d: -f1)
prog=
for k in $nums; do prog="$prog${k}d;"; done
s=$(mktemp -- "$d/.authorized_keys.autohotfix.XXXXXX") || { rm -f -- "$t"; fail mktemp; }
sed -e "$prog" -- "$f" > "$s" && cmp -s -- "$s" "$t"; same=$?
rm -f -- "$s"
if [ "$got" != "$want" ] || [ "$got_lines" != "$want_lines" ] || [ "$left" != 0 ] ||
   [ "$same" != 0 ]; then
  rm -f -- "$t"
  refuse unproven
fi
chmod --reference="$f" -- "$t" || { rm -f -- "$t"; fail mode; }
chgrp --reference="$f" -- "$t" || { rm -f -- "$t"; fail group; }
if [ "$(stat -c '%s %y %i' -- "$f")" != "$st0" ]; then rm -f -- "$t"; refuse changed; fi
mv -f -- "$t" "$f" || { rm -f -- "$t"; fail mv; }
grep -aqxF -e "$line" -- "$f"; rc=$?
[ "$rc" -eq 1 ] || fail still-present
echo 'autohotfix-remove: removed'
"""
)
# Read-only (re-key, launch review B3): stdin is "<comment> <key base64>"; print every line
# holding either, then a marker. Python keeps the lines with the comment or the key as a field
# (p27 G5, G3 (a): a line with our key in another shape is seen, never taken for "none").
INSPECT_SCRIPT = (
    _COMMON
    + r"""c=${line%% *}
k=${line#* }
case $c$k in *' '*) refuse bad-line ;; esac
[ -n "$c" ] && [ -n "$k" ] && [ "$c" != "$line" ] || refuse bad-line
[ -e "$f" ] || { echo 'autohotfix-inspect: none'; exit 0; }
grep -aF -e "$c" -e "$k" -- "$f"; rc=$?
[ "$rc" -le 1 ] || fail grep
echo 'autohotfix-inspect: done'
"""
)
