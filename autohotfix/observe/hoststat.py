# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host resources and systemd workers in one constant read-only script (decision 0079 r1-r3).

``read`` makes ONE ``sh -c SCRIPT sh`` call (no argument, no config value in the script).
The script prints a fixed set of sections, each headed by a line ``@@<name>`` and always
printed, empty when its command is missing. ``parse`` turns each section into a value or,
when it is empty or cannot be parsed, into ``None`` plus the section's name in
``HostStat.missing``; it never raises on host output and never guesses a value.

Privacy (0056 r3, 0079 r2): a template instance is cut at the first ``@`` while each line is
read (``vpn@wg0.service`` -> ``vpn@….service``), before the name is kept anywhere. No raw
line reaches ``why``, ``missing`` or any returned value; ``missing`` holds section names only.

Units:

- ``HostStat.units`` holds WORKERS only (0079 r3): services whose ActiveState is
  ``active``, ``activating``, ``reloading`` or ``failed``; services that are enabled,
  inactive and have an empty ``TriggeredBy``; and every timer. Every other unit in the
  ``show`` output is read only to resolve a timer's result and is then dropped.
- A timer's ``result`` is the ``Result`` of its activated service (its ``Unit=``) when that
  service is in the same ``show`` output, else the timer's own ``Result`` (ruling R1). The
  lookup is by the cut name, so a templated timer whose services are several instances takes
  the worst of them (any Result other than ``success``).
- Instances of one template collapse into one UnitStat with ``count`` = the number of
  instances. The kept fields are those of the worst instance by ActiveState (failed, then
  activating/reloading or any other state, then inactive, then active; ties keep the first
  in output order); ``result`` is the first non-``success`` Result among the instances;
  ``restarts`` and ``memory`` are the sums of the known values (``None`` when none is
  known); ``triggered`` is true when any instance is triggered.
- The ``show`` batch is capped at 400 units in the script: timers and the services they
  activate first, then the rest. When the cap cut units, ``HostStat.truncated`` is True
  (section ``@@cap`` printed ``truncated``); the storage layer records it as
  "units: truncated". A cap section that cannot be read leaves ``truncated`` False and puts
  ``"cap"`` in ``missing``.
- systemd older than 245 has no ``TriggeredBy`` property: there every service reads as
  untriggered, so an enabled, inactive service that a timer starts shows as an idle worker.
- The script writes nothing on the host: it uses no here-documents (bash spills a large one
  to a temp file under ``$TMPDIR``); the unit lists are split by ``IFS`` in ``for`` loops with
  globbing off (``set -f``), in the main shell.
- Timestamps: the script runs ``systemctl`` with ``TZ=UTC0 LC_ALL=C``, so ``LastTriggerUSec``
  and ``NextElapseUSecRealtime`` read as ``Day YYYY-MM-DD HH:MM:SS UTC`` (or ``@<seconds>``
  on a systemd printing unix stamps); both become realtime microseconds, anything else
  (``n/a``, ``0``, empty, another zone) is ``None``.

CPU: ``cpu_total`` is the sum of the first eight ``/proc/stat`` cpu fields (user through
steal; guest time is already inside user) and ``cpu_busy`` = total - idle - iowait (0079 r5).
Both are raw counters; the percentage needs the previous sample and is not computed here.
"""

from __future__ import annotations

import calendar
import math
import re
from dataclasses import dataclass

from autohotfix.inventory.probes import Section, fail
from autohotfix.target.runner import Runner, TargetUnreachable

_TIMEOUT = 20.0  # 0056 r8
CAP = 400

SCRIPT = r"""
set -f
LC_ALL=C
TZ=UTC0
export LC_ALL TZ
echo @@stat
head -1 /proc/stat 2>/dev/null
echo @@mem
grep -E '^(MemTotal|MemAvailable):' /proc/meminfo 2>/dev/null
echo @@load
cat /proc/loadavg 2>/dev/null
echo @@cores
getconf _NPROCESSORS_ONLN 2>/dev/null
echo @@uptime
cat /proc/uptime 2>/dev/null
echo @@kernel
uname -r 2>/dev/null
echo @@os
if test -r /etc/os-release; then
  id=
  ver=
  for kv in $(grep -E '^(ID|VERSION_ID)=' /etc/os-release 2>/dev/null); do
    val=${kv#*=}
    val=${val#[\"\']}
    val=${val%[\"\']}
    case "$kv" in ID=*) id=$val ;; VERSION_ID=*) ver=$val ;; esac
  done
  echo "$id $ver"
fi
echo @@virt
v=$(systemd-detect-virt 2>/dev/null)
echo "${v:-unknown}"
echo @@reboot
if test -e /run/reboot-required; then echo yes; else echo no; fi
ul=$(systemctl list-units --type=service,timer --all --no-legend --plain --no-pager 2>/dev/null)
tl=$(systemctl list-timers --all --no-legend --plain --no-pager 2>/dev/null)
echo @@units
if [ -n "$ul" ]; then printf '%s\n' "$ul"; fi
n=0
trunc=no
seen=' '
list=
ok_name() {
  case "$1" in ''|-*|*[!A-Za-z0-9:_.@\\-]*) return 1 ;; esac
  case "$1" in *.service|*.timer) return 0 ;; esac
  return 1
}
add() {
  ok_name "$1" || return 0
  case "$seen" in *" $1 "*) return 0 ;; esac
  if [ "$n" -ge 400 ]; then trunc=yes; return 0; fi
  seen="$seen$1 "
  n=$((n+1))
  list="$list$1
"
}
pair() {
  while [ $# -gt 2 ]; do shift; done
  case "$1" in
    *.timer) add "$1"; add "$2" ;;
    *) case "$2" in *.timer) add "$2" ;; esac ;;
  esac
}
first() {
  a=$1
  case "$1" in '●'|'*') a=$2 ;; esac
}
nl='
'
ws=' 	'
IFS=$nl
for line in $tl; do
  IFS=$ws
  pair $line
  IFS=$nl
done
for line in $ul; do
  IFS=$ws
  first $line
  IFS=$nl
  case "$a" in *.timer) add "$a" ;; esac
done
for line in $ul; do
  IFS=$ws
  first $line
  IFS=$nl
  add "$a"
done
set -- $list
IFS=" $ws$nl"
echo @@show
if [ $# -gt 0 ]; then
  systemctl show --no-pager -p Id,ActiveState,SubState,Result,NRestarts,MemoryCurrent,ActiveEnterTimestampMonotonic,UnitFileState,TriggeredBy,Unit,LastTriggerUSec,NextElapseUSecRealtime -- "$@" 2>/dev/null
fi
echo @@cap
if [ "$trunc" = yes ]; then echo truncated; else echo complete; fi
exit 0
"""

SECTIONS = (
    "stat",
    "mem",
    "load",
    "cores",
    "uptime",
    "kernel",
    "os",
    "virt",
    "reboot",
    "units",
    "show",
    "cap",
)

_HEADER = re.compile(r"@@([a-z]{1,16})")
_NAME = re.compile(r"[A-Za-z0-9:_.\\-]{1,200}(?:@…)?\.(service|timer)")
_WORD = re.compile(r"[a-z0-9-]{0,32}")
_INT = re.compile(r"[0-9]{1,20}")
_KERNEL = re.compile(r"[A-Za-z0-9._+~-]{1,64}")
_OS = re.compile(r"([a-z0-9._-]{1,32})(?: ([A-Za-z0-9._~-]{1,32}))?")
_MEM = re.compile(r"(MemTotal|MemAvailable):\s+([0-9]{1,15}) kB")
_STAMP = re.compile(
    r"(?:[A-Za-z]{3} )?([0-9]{4})-([0-9]{2})-([0-9]{2}) "
    r"([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))? (?:UTC|GMT)"
)
_UNIX = re.compile(r"@([0-9]{1,12})")
_SUFFIX = re.compile(r"[A-Za-z0-9]{1,16}")
_UNSET = 2**63  # systemd prints UINT64_MAX (or a huge value) for "not set"
_VM = frozenset(
    [
        "kvm",
        "qemu",
        "amazon",
        "zvm",
        "vmware",
        "microsoft",
        "oracle",
        "powervm",
        "xen",
        "bochs",
        "uml",
        "parallels",
        "bhyve",
        "qnx",
        "acrn",
        "apple",
        "sre",
        "google",
        "vm-other",
    ]
)
_LXC = frozenset({"lxc", "lxc-libvirt"})
_CONTAINER = frozenset(
    [
        "systemd-nspawn",
        "docker",
        "podman",
        "rkt",
        "wsl",
        "proot",
        "pouch",
        "openvz",
        "container-other",
    ]
)
_WORKER_ACTIVE = frozenset({"active", "activating", "reloading", "failed"})


@dataclass(frozen=True)
class UnitStat:
    name: str  # instance already cut: "vpn@….service"
    kind: str  # "service" | "timer"
    active: str  # ActiveState; "" when unknown
    sub: str
    result: str
    unit_file: str  # UnitFileState
    restarts: int | None
    memory: int | None  # bytes
    since_mono_us: int | None
    triggered: bool  # TriggeredBy non-empty
    last_us: int | None  # timers, realtime µs
    next_us: int | None
    count: int = 1  # >1 after template collapse


@dataclass(frozen=True)
class HostStat:
    cpu_busy: int | None
    cpu_total: int | None
    mem_total: int | None  # bytes
    mem_available: int | None
    load1: float | None
    cores: int | None
    uptime_s: float | None
    kernel: str | None
    distro: str | None  # "debian 12"
    virt: str | None  # "vm" | "lxc" | "host" | None
    reboot_required: bool
    units: tuple[UnitStat, ...]
    missing: tuple[str, ...]  # sections that were absent, empty or unparsable
    truncated: bool = False  # the show batch hit CAP; units beyond it are absent


def cut_instance(name: str) -> str:
    """``foo@bar.service`` -> ``foo@….service``; the cut is at the first ``@``."""
    prefix, at, rest = name.partition("@")
    if not at:
        return name
    _, dot, suffix = rest.rpartition(".")
    if dot and _SUFFIX.fullmatch(suffix):
        return f"{prefix}@….{suffix}"
    return f"{prefix}@…"


def _split(text: str) -> tuple[dict[str, list[str]], set[str]]:
    sections: dict[str, list[str]] = {}
    bad: set[str] = set()
    cur: list[str] | None = None
    for line in text.splitlines():
        m = _HEADER.fullmatch(line)
        if m is not None:
            name = m.group(1)
            if name in sections:
                bad.add(name)
            cur = sections.setdefault(name, [])
            continue
        if cur is not None:
            cur.append(line)
    return sections, bad


def _one(lines: list[str]) -> str | None:
    body = [ln.strip() for ln in lines if ln.strip()]
    return body[0] if len(body) == 1 else None


def _float(lines: list[str]) -> float | None:
    line = _one(lines)
    if line is None:
        return None
    try:
        v = float(line.split()[0])
    except (ValueError, IndexError):
        return None
    return v if math.isfinite(v) and v >= 0 else None


def _stat(lines: list[str]) -> tuple[int, int] | None:
    line = _one(lines)
    if line is None:
        return None
    cols = line.split()
    if not cols or cols[0] != "cpu" or len(cols) < 6:
        return None
    if not all(_INT.fullmatch(c) for c in cols[1:]):
        return None
    vals = [int(c) for c in cols[1:9]]
    total = sum(vals)
    busy = total - vals[3] - vals[4]
    return (busy, total) if busy >= 0 else None


def _mem(lines: list[str]) -> tuple[int, int] | None:
    got: dict[str, int] = {}
    for line in lines:
        if not line.strip():
            continue
        m = _MEM.fullmatch(line.strip())
        if m is None or m.group(1) in got:
            return None
        got[m.group(1)] = int(m.group(2)) * 1024
    if set(got) != {"MemTotal", "MemAvailable"}:
        return None
    return got["MemTotal"], got["MemAvailable"]


def _cores(lines: list[str]) -> int | None:
    line = _one(lines)
    if line is None or not _INT.fullmatch(line):
        return None
    n = int(line)
    return n if n >= 1 else None


def _kernel(lines: list[str]) -> str | None:
    line = _one(lines)
    return line if line is not None and _KERNEL.fullmatch(line) else None


def _os(lines: list[str]) -> str | None:
    line = _one(lines)
    if line is None:
        return None
    m = _OS.fullmatch(line)
    if m is None:
        return None
    return f"{m.group(1)} {m.group(2)}" if m.group(2) else m.group(1)


def _virt(lines: list[str]) -> tuple[str | None, bool]:
    """(kind, understood). A known container other than LXC has no kind (0079 r6)."""
    line = _one(lines)
    if line == "none":
        return "host", True
    if line in _LXC:
        return "lxc", True
    if line in _VM:
        return "vm", True
    if line in _CONTAINER:
        return None, True
    return None, False


def _reboot(lines: list[str]) -> bool | None:
    line = _one(lines)
    return {"yes": True, "no": False}.get(line or "")


def _units_ok(lines: list[str]) -> bool:
    """The list-units section is usable when it is non-empty and some line names a unit."""
    for line in lines:
        cols = line.split()
        if cols and cols[0] in ("●", "*"):
            cols = cols[1:]
        if cols and _NAME.fullmatch(cut_instance(cols[0])):
            return True
    return False


def _uint(value: str) -> int | None:
    if not _INT.fullmatch(value):
        return None
    n = int(value)
    return n if n < _UNSET else None


def _stamp(value: str) -> int | None:
    m = _UNIX.fullmatch(value)
    if m is not None:
        n = int(m.group(1))
        return n * 1_000_000 if n > 0 else None
    m = _STAMP.fullmatch(value)
    if m is None:
        return None
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    frac = (m.group(7) or "").ljust(6, "0")
    try:
        secs = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    if not (1 <= mo <= 12 and 1 <= d <= 31 and h < 24 and mi < 60 and s < 61):
        return None
    return secs * 1_000_000 + int(frac)


_Block = dict[str, str | bool]


def _blocks(lines: list[str]) -> list[_Block] | None:
    """Show blocks with names already cut; None when the section is not show output.

    Each line is reduced to the one value kept from it before the next line is read: names
    are cut, TriggeredBy becomes a bool, other values must be short lowercase words or
    numbers/timestamps (anything else is dropped as unknown).
    """
    out: list[_Block] = []
    cur: _Block = {}
    for line in [*lines, ""]:
        if not line.strip():
            if cur:
                if "Id" not in cur:
                    return None
                out.append(cur)
                cur = {}
            continue
        key, sep, value = line.partition("=")
        if not sep or not key.isalpha():
            return None
        if key in ("Id", "Unit"):
            value = cut_instance(value.strip())
            if key == "Id" and not _NAME.fullmatch(value):
                value = ""  # never a unit name: the block is dropped below
            cur[key] = value
        elif key == "TriggeredBy":
            cur[key] = bool(value.strip())
        elif key in ("LastTriggerUSec", "NextElapseUSecRealtime"):
            st = _stamp(value.strip())
            cur[key] = "" if st is None else str(st)
        elif key in ("NRestarts", "MemoryCurrent", "ActiveEnterTimestampMonotonic"):
            n = _uint(value.strip())
            cur[key] = "" if n is None else str(n)
        else:
            v = value.strip()
            cur[key] = v if _WORD.fullmatch(v) else ""
    return [b for b in out if b["Id"]]


def _s(b: _Block, key: str) -> str:
    v = b.get(key, "")
    return v if isinstance(v, str) else ""


def _n(b: _Block, key: str, *, zero_unknown: bool = False) -> int | None:
    v = _s(b, key)
    if not v:
        return None
    n = int(v)
    return None if zero_unknown and n == 0 else n


def _bad_result(r: str) -> bool:
    return bool(r) and r != "success"


def _is_worker(u: UnitStat) -> bool:
    if u.kind == "timer" or u.active in _WORKER_ACTIVE:
        return True
    return u.unit_file == "enabled" and u.active == "inactive" and not u.triggered


def _rank(active: str) -> int:
    """Lower is worse: failed, then activating/reloading/other, then inactive, then active."""
    return {"failed": 0, "inactive": 2, "active": 3}.get(active, 1)


def _sum(vals: list[int | None]) -> int | None:
    known = [v for v in vals if v is not None]
    return sum(known) if known else None


def _collapse(units: list[UnitStat]) -> tuple[UnitStat, ...]:
    groups: dict[str, list[UnitStat]] = {}
    for u in units:
        groups.setdefault(u.name, []).append(u)
    out = []
    for group in groups.values():
        if len(group) == 1:
            out.append(group[0])
            continue
        base = min(group, key=lambda u: _rank(u.active))  # min keeps the first on a tie
        bad = [u.result for u in group if _bad_result(u.result)]
        out.append(
            UnitStat(
                name=base.name,
                kind=base.kind,
                active=base.active,
                sub=base.sub,
                result=bad[0] if bad else base.result,
                unit_file=base.unit_file,
                restarts=_sum([u.restarts for u in group]),
                memory=_sum([u.memory for u in group]),
                since_mono_us=base.since_mono_us,
                triggered=any(u.triggered for u in group),
                last_us=base.last_us,
                next_us=base.next_us,
                count=len(group),
            )
        )
    return tuple(out)


def _units(blocks: list[_Block]) -> tuple[UnitStat, ...]:
    results: dict[str, list[str]] = {}
    for b in blocks:
        if _s(b, "Id").endswith(".service"):
            results.setdefault(_s(b, "Id"), []).append(_s(b, "Result"))
    all_units: list[UnitStat] = []
    for b in blocks:
        name = _s(b, "Id")
        kind = name.rpartition(".")[2]
        result = _s(b, "Result")
        if kind == "timer":
            svc = results.get(_s(b, "Unit"))
            if svc:
                bad = [r for r in svc if _bad_result(r)]
                result = bad[0] if bad else svc[0]
        all_units.append(
            UnitStat(
                name=name,
                kind=kind,
                active=_s(b, "ActiveState"),
                sub=_s(b, "SubState"),
                result=result,
                unit_file=_s(b, "UnitFileState"),
                restarts=_n(b, "NRestarts"),
                memory=_n(b, "MemoryCurrent"),
                since_mono_us=_n(b, "ActiveEnterTimestampMonotonic", zero_unknown=True),
                triggered=b.get("TriggeredBy") is True,
                last_us=_n(b, "LastTriggerUSec") if kind == "timer" else None,
                next_us=_n(b, "NextElapseUSecRealtime") if kind == "timer" else None,
            )
        )
    return _collapse([u for u in all_units if _is_worker(u)])


def parse(text: str) -> HostStat:
    """Parse the script's output; never raises on host output (see the module docstring)."""
    sections, dup = _split(text)
    missing: list[str] = []

    def sec(name: str) -> list[str]:
        return [] if name in dup else sections.get(name, [])

    def miss(name: str) -> None:
        if name not in missing:
            missing.append(name)

    stat = _stat(sec("stat"))
    if stat is None:
        miss("stat")
    mem = _mem(sec("mem"))
    if mem is None:
        miss("mem")
    load1 = _float(sec("load"))
    if load1 is None:
        miss("load")
    cores = _cores(sec("cores"))
    if cores is None:
        miss("cores")
    uptime = _float(sec("uptime"))
    if uptime is None:
        miss("uptime")
    kernel = _kernel(sec("kernel"))
    if kernel is None:
        miss("kernel")
    distro = _os(sec("os"))
    if distro is None:
        miss("os")
    virt, virt_ok = _virt(sec("virt"))
    if not virt_ok:
        miss("virt")
    reboot = _reboot(sec("reboot"))
    if reboot is None:
        miss("reboot")
    units: tuple[UnitStat, ...] = ()
    if not _units_ok(sec("units")):
        miss("units")
    else:
        blocks = _blocks(sec("show"))
        if not blocks:
            miss("show")
        else:
            units = _units(blocks)
    cap = _one(sec("cap"))
    if cap not in ("truncated", "complete"):
        miss("cap")
    return HostStat(
        cpu_busy=stat[0] if stat else None,
        cpu_total=stat[1] if stat else None,
        mem_total=mem[0] if mem else None,
        mem_available=mem[1] if mem else None,
        load1=load1,
        cores=cores,
        uptime_s=uptime,
        kernel=kernel,
        distro=distro,
        virt=virt,
        reboot_required=bool(reboot),
        units=units,
        missing=tuple(missing),
        truncated=cap == "truncated",
    )


def read(runner: Runner) -> Section:
    """One read of the host (0079 r1). ``data`` is a HostStat; failures name no host text."""
    try:
        res = runner.run(["sh", "-c", SCRIPT, "sh"], timeout=_TIMEOUT)
    except TargetUnreachable:
        return fail("unreachable")
    if res.timed_out:
        return fail("timed out")
    if res.overflow:
        return fail("output larger than the cap")
    if res.rc != 0:
        return fail(f"rc {res.rc}")
    text = res.stdout.decode("utf-8", "replace")
    if not any(_HEADER.fullmatch(ln) and ln[2:] in SECTIONS for ln in text.splitlines()):
        return fail("no sections")
    return Section(True, parse(text))
