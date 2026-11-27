# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Informational inventory sections (decision 0054 r1, r6, r9; crontab reduced per 0044)."""

import json

import pytest

from autohotfix.inventory import info
from autohotfix.target.runner import FakeRunner, Result

CRON_SECRET = "cron-SENTINEL-7f3e"
CRONTAB = (
    "# m h dom mon dow command\n"
    f"MAILTO=ops@example.com\nAPI_TOKEN={CRON_SECRET}\n"
    f"*/5 * * * * /srv/app/venv/bin/python -m app.sync --token {CRON_SECRET}\n"
    f"@daily PASS={CRON_SECRET} /usr/local/bin/backup.sh --key {CRON_SECRET}\n"
    "\n"
    "0 3 * * 1 curl%stdin-data\n"
)
TIMERS = (
    "Thu 2026-11-27 00:00:00 UTC 5h left Wed 2026-11-26 00:00:00 UTC 18h ago "
    "logrotate.timer logrotate.service\n"
    "n/a n/a n/a n/a apt-daily.timer apt-daily.service\n"
)
APT = "Listing...\nlibssl3/stable-security 3.0.15-1 amd64 [upgradable from: 3.0.14-1]\n" \
      "curl/stable 8.0-2 amd64 [upgradable from: 8.0-1]\n"  # fmt: skip


def _ok(out: str | bytes, err: bytes = b"") -> Result:
    return Result(0, out.encode() if isinstance(out, str) else out, err, False, False)


def _present(binary, there=True):
    rc = 0 if there else 1
    return (["sh", "-c", 'command -v "$1"', "sh", binary], None, Result(rc, b"", b"", False, False))


def _script(cron=None, apt=None, cron_d=None):
    if cron is None:
        cron = [(["crontab", "-l", "-u", "app-owner"], None, _ok(CRONTAB))]
    return [
        (info.TIMERS, None, _ok(TIMERS)),
        *cron,
        (info.CRON_D, None, cron_d or _ok(b"e2scrub_all\0php\0")),
        _present("docker"),
        _present("podman", False),
        (info.APT, None, apt or _ok(APT, b"WARNING: apt does not have a stable CLI interface.\n")),
    ]


def test_info_reads_every_part():
    r = FakeRunner(_script())
    s = info.read(r, ("app-owner",))
    assert s.ok and s.why == ""
    d = s.data
    assert d["timers"]["data"]["timers"] == [
        {"timer": "logrotate.timer", "activates": "logrotate.service"},
        {"timer": "apt-daily.timer", "activates": "apt-daily.service"},
    ]
    assert d["cron"]["data"]["owners"]["app-owner"] == {
        "entries": 3, "commands": ["/srv/app/venv/bin/python", "/usr/local/bin/backup.sh", "curl"]
    }  # fmt: skip
    assert d["cron_d"]["data"]["files"] == ["e2scrub_all", "php"]
    assert d["containers"]["data"] == {"docker": True, "podman": False}
    assert d["apt"]["data"] == {"upgradable": 2}
    r.assert_done()


def test_crontab_text_is_never_kept():
    """Sentinel: env lines, inline assignments and command arguments never leave the probe
    (decision 0044)."""
    s = info.read(FakeRunner(_script()), ("app-owner",))
    blob = json.dumps(s.data) + s.why
    assert CRON_SECRET not in blob and "MAILTO" not in blob and "API_TOKEN" not in blob
    assert "--token" not in blob and "stdin-data" not in blob and "PASS" not in blob


def test_no_crontab_is_zero_entries_not_a_failure():
    none = Result(1, b"", b"no crontab for app-owner\n", False, False)
    s = info.read(FakeRunner(_script(cron=[(["crontab", "-l", "-u", "app-owner"], None, none)])),
                  ("app-owner",))  # fmt: skip
    assert s.ok and s.data["cron"]["data"]["owners"]["app-owner"] == {"entries": 0, "commands": []}


@pytest.mark.parametrize("quote", ["''", "\u2018\u2019"])
def test_missing_cron_d_is_no_files_in_either_locale(quote):
    """Final review I5: GNU find quotes the root as '...' (C) or \u2018...\u2019 (UTF-8);
    neither form of "No such file or directory" is a failure."""
    path = "/etc/cron.d"
    err = f"find: {quote[0]}{path}{quote[1]}: No such file or directory\n".encode()
    s = info.read(FakeRunner(_script(cron_d=Result(1, b"", err, False, False))), ("app-owner",))
    assert s.ok and s.data["cron_d"]["data"] == {"files": [], "missing": True}


def test_a_cron_d_failure_with_another_message_still_fails():
    err = b"find: '/etc/cron.d': Permission denied\n"
    s = info.read(FakeRunner(_script(cron_d=Result(1, b"", err, False, False))), ("app-owner",))
    assert not s.ok and s.data["cron_d"] == {"ok": False, "why": "cron.d: rc 1"}


@pytest.mark.parametrize(
    "res",
    [Result(127, b"", b"env: 'crontab': No such file or directory\n", False, False),
     Result(1, b"", b"sudo: crontab: command not found\n", False, False)],
)  # fmt: skip
def test_no_crontab_command_is_zero_entries_and_a_note(res):
    """Final review I5: cron not installed (rc 127 as root, sudo's message otherwise) is zero
    entries with a note, never a failure; no further owner is asked."""
    r = FakeRunner(_script(cron=[(["crontab", "-l", "-u", "app-owner"], None, res)]))
    s = info.read(r, ("app-owner", "site-owner"))
    assert s.ok and s.why == "crontab not installed: no user crontabs"
    assert s.data["cron"] == {"ok": True, "data": {"owners": {}, "installed": False},
                              "note": "crontab not installed: no user crontabs"}  # fmt: skip
    r.assert_done()


def test_crontab_rc_127_note_reaches_the_inventory_notes(tmp_path):
    from autohotfix.approve import bootstrap
    from autohotfix.config.write import load_live
    from autohotfix.inventory.run import inventory_host
    from autohotfix.state.store import Store
    from tests.inventory.test_run import CONN, HOST, FakeHv, HostFake, host_answers

    answers = host_answers()
    answers[("crontab", "-l", "-u", "app-owner")] = Result(127, b"", b"", False, False)
    del answers[("crontab", "-l", "-u", "site-owner")]
    store = Store(tmp_path / "state.db")
    try:
        bootstrap(tmp_path / "c", {"schema": 1, "hypervisors": [CONN], "hosts": [HOST]}, "op",
                  store)  # fmt: skip
        cfg = load_live(tmp_path / "c")[1]
        res = inventory_host(store, cfg, cfg.hosts[0], HostFake(answers), {"lab": FakeHv()})
    finally:
        store.close()
    assert res.outcome == "passed" and "info: crontab not installed: no user crontabs" in res.notes


def test_bad_owner_never_reaches_argv_and_section_is_incomplete():
    r = FakeRunner(_script(cron=[]))
    s = info.read(r, ("Bad;Owner",))
    assert not s.ok and not s.data["cron"]["ok"] and "not a POSIX user name" in s.why
    assert all("Bad;Owner" not in c.argv for c in r.calls)
    r.assert_done()


def test_apt_failure_is_a_failed_part_others_kept():
    s = info.read(FakeRunner(_script(apt=Result(100, b"", b"E: x", False, False))), ("app-owner",))
    assert not s.ok and s.why == "apt list --upgradable: rc 100"
    assert s.data["apt"] == {"ok": False, "why": "apt list --upgradable: rc 100"}
    assert s.data["timers"]["ok"] and s.data["containers"]["ok"]


def _words(crontab: str) -> dict:
    run = [(["crontab", "-l", "-u", "app-owner"], None, _ok(crontab))]
    s = info.read(FakeRunner(_script(cron=run)), ("app-owner",))
    return s.data["cron"]["data"]["owners"]["app-owner"]


def test_backslash_escaped_env_value_is_never_a_command_word():
    """`TOKEN=abc\\ part2 cmd`: part2 belongs to the value (decision 0044)."""
    got = _words(f"* * * * * TOKEN={CRON_SECRET}\\ part2 /bin/cmd --x\n"
                 f"* * * * * K=a\\\\ /bin/two\n")  # fmt: skip
    assert got == {"entries": 2, "commands": ["/bin/cmd", "/bin/two"]}
    assert "part2" not in json.dumps(got) and CRON_SECRET not in json.dumps(got)


def test_quoted_env_value_with_spaces_is_never_a_command_word():
    got = _words(f"* * * * * PASS=\"x {CRON_SECRET} y\" /usr/bin/q\n"
                 f"@hourly A='p {CRON_SECRET}' B=\"c d\" /usr/bin/r\n")  # fmt: skip
    assert got == {"entries": 2, "commands": ["/usr/bin/q", "/usr/bin/r"]}
    assert CRON_SECRET not in json.dumps(got)


def test_unparseable_shell_syntax_is_a_fixed_placeholder():
    got = _words(f"* * * * * T=\"{CRON_SECRET} /bin/a\n"
                 f"* * * * * T=$(cat /x) /bin/b\n"
                 f"* * * * * T=`id` /bin/c\n"
                 f"* * * *\n")  # fmt: skip
    assert got == {"entries": 4, "commands": ["(unparsed)"] * 4}
    assert CRON_SECRET not in json.dumps(got)
