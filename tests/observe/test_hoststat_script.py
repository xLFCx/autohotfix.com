# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The constant host-status script run locally with sh and stub commands (decision 0079 r1)."""

import os
import shutil
import subprocess

from autohotfix.observe import hoststat

HEADERS = [f"@@{s}" for s in hoststat.SECTIONS]
SH = shutil.which("sh") or "/bin/sh"

_SYSTEMCTL = r"""#!/bin/sh
case "$1" in
  list-units) cat "$STUBDIR/units.txt" ;;
  list-timers) cat "$STUBDIR/timers.txt" ;;
  show)
    printf '%s\n' "$@" > "$STUBDIR/show-args.txt"
    seen=0
    for a in "$@"; do
      if [ "$seen" = 1 ]; then
        case "$a" in
          *.timer) printf 'Id=%s\nUnit=%s\nActiveState=active\nSubState=waiting\nResult=success\nUnitFileState=enabled\nTriggeredBy=\nLastTriggerUSec=Fri 2026-12-04 10:00:00 UTC\nNextElapseUSecRealtime=n/a\n\n' "$a" "${a%.timer}.service" ;;
          report.service) printf 'Id=%s\nActiveState=inactive\nSubState=dead\nResult=exit-code\nUnitFileState=static\nTriggeredBy=report.timer\n\n' "$a" ;;
          *) printf 'Id=%s\nActiveState=active\nSubState=running\nResult=success\nNRestarts=0\nMemoryCurrent=[not set]\nActiveEnterTimestampMonotonic=1\nUnitFileState=enabled\nTriggeredBy=\n\n' "$a" ;;
        esac
      fi
      [ "$a" = "--" ] && seen=1
    done
    ;;
esac
exit 0
"""


def _stub(d, name, body):
    p = d / name
    p.write_text(body)
    p.chmod(0o755)


def _bin(tmp_path, units, timers=""):
    b = tmp_path / "bin"
    b.mkdir()
    _stub(b, "systemctl", _SYSTEMCTL)
    _stub(b, "systemd-detect-virt", "#!/bin/sh\necho kvm\n")
    _stub(b, "uname", "#!/bin/sh\necho 6.1.0-28-amd64\n")
    (tmp_path / "units.txt").write_text(units)
    (tmp_path / "timers.txt").write_text(timers)
    return b


def _run(path, stubdir):
    env = {"PATH": path, "STUBDIR": str(stubdir)}
    return subprocess.run(
        [SH, "-c", hoststat.SCRIPT, "sh"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        cwd=str(stubdir),
    )


def _headers(out):
    return [ln for ln in out.splitlines() if ln.startswith("@@")]


UNITS = (
    "shop.service loaded active running Shop\n"
    "● boom.service loaded failed failed Boom\n"
    "vpn@192.0.2.7.service loaded active running V\n"
    "report.timer loaded active waiting Report\n"
)
TIMERS = (
    "Fri 2026-12-04 11:00:00 UTC 5min Fri 2026-12-04 10:00:00 UTC 55min ago "
    "report.timer report.service\n"
)


def test_sections_in_order_and_parse_clean(tmp_path):
    """decision 0079 r1: every section prints in order; parse() finds nothing missing."""
    b = _bin(tmp_path, UNITS, TIMERS)
    p = _run(f"{b}:{os.environ['PATH']}", tmp_path)
    assert _headers(p.stdout) == HEADERS
    hs = hoststat.parse(p.stdout)
    assert hs.missing == () and hs.virt == "vm" and hs.kernel == "6.1.0-28-amd64"
    names = {u.name for u in hs.units}
    assert names == {"shop.service", "boom.service", "vpn@….service", "report.timer"}
    assert "192.0.2.7" not in repr(hs) and hs.truncated is False
    assert next(u for u in hs.units if u.name == "report.timer").result == "exit-code"
    args = (tmp_path / "show-args.txt").read_text().splitlines()
    i = args.index("--")
    assert "-p" in args[:i] and "Unit" in args[args.index("-p") + 1].split(",")
    assert args[i + 1 : i + 3] == ["report.timer", "report.service"]


def test_cap_400_timers_first(tmp_path):
    """decision 0079 r1: 450 units -> 400 in show, timers and their services first, truncated."""
    svcs = "".join(f"s{i:03}.service loaded active running S\n" for i in range(440))
    tims = "".join(f"t{i}.timer loaded active waiting T\n" for i in range(5))
    timers = "".join(f"n/a n/a n/a n/a t{i}.timer job{i}.service\n" for i in range(5))
    b = _bin(tmp_path, svcs + tims, timers)
    p = _run(f"{b}:{os.environ['PATH']}", tmp_path)
    args = (tmp_path / "show-args.txt").read_text().splitlines()
    shown = args[args.index("--") + 1 :]
    assert len(shown) == 400
    assert shown[:10] == [x for i in range(5) for x in (f"t{i}.timer", f"job{i}.service")]
    hs = hoststat.parse(p.stdout)
    assert hs.truncated is True and "cap" not in hs.missing


def test_unsafe_names_never_reach_show(tmp_path):
    """decision 0079 r1: names outside the unit charset or starting with - are not passed."""
    units = "-x.service loaded active running X\n$(touch pwned).service loaded a b c\n"
    units += "ok.service loaded active running O\n*.service loaded a b c\n"
    b = _bin(tmp_path, units)
    _run(f"{b}:{os.environ['PATH']}", tmp_path)
    args = (tmp_path / "show-args.txt").read_text().splitlines()
    assert args[args.index("--") + 1 :] == ["ok.service"]
    assert not (tmp_path / "pwned").exists()


def test_no_systemctl_still_prints_every_header(tmp_path):
    """decision 0079 r1: without systemd every section still prints; units are unknown."""
    b = tmp_path / "bin"
    b.mkdir()
    for tool in ("head", "grep", "cat", "getconf", "uname"):
        found = shutil.which(tool)
        assert found
        (b / tool).symlink_to(found)
    p = _run(str(b), tmp_path)
    assert p.returncode == 0 and _headers(p.stdout) == HEADERS
    hs = hoststat.parse(p.stdout)
    assert hs.units == () and "units" in hs.missing and "virt" in hs.missing
    assert hs.mem_total is not None and hs.cpu_total is not None


BASH = shutil.which("bash")
STRACE = shutil.which("strace")


def _big_units(n=1200):
    # ~90 bytes a line: well past the 64 KB pipe size that makes bash spill a here-doc to disk
    return "".join(
        f"big-unit-number-{i:05}.service loaded active running A long description {i:05}\n"
        for i in range(n)
    )


def _run_bash(b, stubdir, tmpdir, prefix=()):
    env = {"PATH": f"{b}:{os.environ['PATH']}", "STUBDIR": str(stubdir), "TMPDIR": str(tmpdir)}
    return subprocess.run(
        [*prefix, BASH, "-c", hoststat.SCRIPT, "sh"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        cwd=str(stubdir),
    )


def test_bash_unwritable_tmpdir_show_complete(tmp_path):
    """decision 0079 r1: >64 KB of units under bash with an unwritable TMPDIR still shows all."""
    import pytest

    if BASH is None:
        pytest.skip("no bash")
    units = _big_units()
    assert len(units) > 64 * 1024
    b = _bin(tmp_path, units)
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o555)
    p = _run_bash(b, tmp_path, ro)
    assert _headers(p.stdout) == HEADERS
    args = (tmp_path / "show-args.txt").read_text().splitlines()
    shown = args[args.index("--") + 1 :]
    assert shown == [f"big-unit-number-{i:05}.service" for i in range(hoststat.CAP)]
    hs = hoststat.parse(p.stdout)
    assert hs.truncated is True and len(hs.units) == hoststat.CAP and hs.missing == ()


def test_script_creates_no_file(tmp_path):
    """decision 0079 r1: nothing is written on the host: no here-doc temp file, under bash."""
    import pytest

    if BASH is None or STRACE is None:
        pytest.skip("needs bash and strace")
    assert "<<" not in hoststat.SCRIPT
    b = _bin(tmp_path, _big_units(), TIMERS)
    t = tmp_path / "t"
    t.mkdir()
    log = tmp_path / "trace.log"
    prefix = (STRACE, "-f", "-qq", "-e", "trace=open,openat,creat", "-o", str(log))
    try:
        _run_bash(b, tmp_path, t, prefix)
    except subprocess.CalledProcessError:
        pytest.skip("strace cannot trace here")
    created = [ln for ln in log.read_text().splitlines() if str(t) in ln and "O_CREAT" in ln]
    assert created == [] and list(t.iterdir()) == []


def _os_of(tmp_path, text, sh=SH):
    """The distro the script reports for an os-release file with `text`: the constant script
    with only its os-release path pointed at a temp file."""
    f = tmp_path / "os-release"
    f.write_text(text)
    assert hoststat.SCRIPT.count("/etc/os-release") >= 1
    script = hoststat.SCRIPT.replace("/etc/os-release", str(f))
    b = _bin(tmp_path, UNITS, TIMERS)
    env = {"PATH": f"{b}:{os.environ['PATH']}", "STUBDIR": str(tmp_path)}
    p = subprocess.run([sh, "-c", script, "sh"], env=env, capture_output=True, text=True,
                       check=True, cwd=str(tmp_path))  # fmt: skip
    return hoststat.parse(p.stdout).distro


def test_os_release_is_read_not_sourced(tmp_path):
    """Fix wave 9: /etc/os-release is read with grep, never sourced: a command in it is not
    run; quoted, single-quoted and bare values give the same distro as before."""
    assert ". /etc/os-release" not in hoststat.SCRIPT
    cases = [
        ('NAME="Debian GNU/Linux"\nID=debian\nVERSION_ID="12"\n', "debian 12"),
        ("ID='ubuntu'\nVERSION_ID='24.04'\n", "ubuntu 24.04"),
        ("ID=alpine\n", "alpine"),
        ("ID_LIKE=debian\nVERSION_CODENAME=x\nID=debian\nVERSION_ID=13\n", "debian 13"),
    ]
    for sh in filter(None, (SH, BASH)):
        for i, (text, want) in enumerate(cases):
            d = tmp_path / f"{os.path.basename(sh)}{i}"
            d.mkdir()
            assert _os_of(d, text, sh) == want, (sh, text)
        d = tmp_path / f"{os.path.basename(sh)}-evil"
        d.mkdir()
        evil = f"touch {d}/pwned\nID=debian\nVERSION_ID=12\n"
        assert _os_of(d, evil, sh) == "debian 12"
        assert not (d / "pwned").exists()
