# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Unit probes, health polling, preflight (FakeRunner-scripted; nothing sleeps for real)."""

from __future__ import annotations

import pytest

from autohotfix.config.model import Health
from autohotfix.lanes.result import Step
from autohotfix.pickup.probe import ProbeFailed, UnitState, check_health, preflight, probe_unit
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

UNIT = "exampleapp.service"
SHOW = [
    "systemctl",
    "show",
    "--no-pager",
    "-p",
    "LoadState,ActiveState,MainPID,ExecMainStartTimestampMonotonic,ControlGroup,ExecStart",
    "--",
    UNIT,
]
CG = "/system.slice/exampleapp.service"
PROCS = [
    "find",
    "--",
    f"/sys/fs/cgroup{CG}",
    "-name",
    "cgroup.procs",
    "-exec",
    "cat",
    "--",
    "{}",
    "+",
]
SS = ["ss", "-Hltnp"]
UID = ["id", "-u"]


def ok(text: str) -> Result:
    return Result(0, text.encode(), b"")


def show_text(
    *,
    load="loaded",
    active="active",
    pid="134",
    mono="157908636822",
    cg=CG,
    execstart="/usr/bin/exampleapp --port 8080",
):
    es = (
        f"{{ path=/usr/bin/exampleapp ; argv[]={execstart} ; ignore_errors=no ; "
        "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
        if execstart
        else ""
    )
    return (
        f"MainPID={pid}\nExecMainStartTimestampMonotonic={mono}\nExecStart={es}\n"
        f"ControlGroup={cg}\nLoadState={load}\nActiveState={active}\n"
    )


SS_TEXT = (
    'LISTEN 0      100    127.0.0.1:25 0.0.0.0:* users:(("master",pid=354,fd=13))\n'
    'LISTEN 0      4096           *:8080     *:* users:(("exampleapp",pid=134,fd=3),("systemd",pid=1,fd=73))\n'
    'LISTEN 0      4096        [::]:9090  [::]:* users:(("exampleapp",pid=135,fd=4))\n'
    'LISTEN 0      4096     0.0.0.0:7000  0.0.0.0:* users:(("other",pid=999,fd=4))\n'
    "LISTEN 0      100        [::1]:25    [::]:* \n"
)


SS_ATTRIBUTED = SS_TEXT.replace(
    "[::1]:25    [::]:* \n", '[::1]:25    [::]:* users:(("master",pid=354,fd=14))\n'
)


def _reads(*script):
    """A read whose connection drops is sent once more (0021): the entry is met twice."""
    return FakeRunner([e for e in script for _ in range(1 + isinstance(e[2], TargetUnreachable))])


def probe(text: str, procs="134\n135\n", ss=SS_TEXT, uid="1000\n") -> UnitState:
    script = [(SHOW, None, ok(text)), (PROCS, None, ok(procs)), (SS, None, ok(ss))]
    if any("users:(" not in ln for ln in ss.splitlines()):
        script.append((UID, None, ok(uid)))
    r = FakeRunner(script)
    st = probe_unit(r, UNIT)
    r.assert_done()
    return st


def test_realistic_block_with_ports_from_two_pids_and_foreign_pids_ignored():
    st = probe(show_text())
    assert st == UnitState(
        "loaded",
        "active",
        134,
        157908636822,
        ("/usr/bin/exampleapp", "--port", "8080"),
        frozenset({8080, 9090}),
        False,
    )


def test_quoted_argument_is_split_like_a_shell():
    st = probe(show_text(execstart='/usr/bin/exampleapp --name "two words" -x'))
    assert st.exec_argv == ("/usr/bin/exampleapp", "--name", "two words", "-x")


def test_inactive_unit_main_pid_zero_and_no_cgroup_calls():
    r = FakeRunner([(SHOW, None, ok(show_text(active="inactive", pid="0", mono="0", cg="")))])
    st = probe_unit(r, UNIT)
    r.assert_done()
    assert st.main_pid == 0 and st.ports == frozenset() and st.active == "inactive"


def test_active_with_empty_cgroup_skips_port_calls():
    r = FakeRunner([(SHOW, None, ok(show_text(cg="")))])
    assert probe_unit(r, UNIT).ports == frozenset()
    r.assert_done()


def test_not_found_is_returned_not_raised():
    text = show_text(load="not-found", active="inactive", pid="0", mono="0", cg="", execstart="")
    st = probe_unit(FakeRunner([(SHOW, None, ok(text))]), UNIT)
    assert st.load == "not-found" and st.exec_argv == ()


@pytest.mark.parametrize(
    "text",
    [
        "garbage",
        show_text().replace("MainPID=134\n", ""),
        show_text() + "MainPID=1\n",
        show_text(pid=""),
        show_text(pid="abc"),
        show_text(mono=""),
        show_text(mono="x1"),
        show_text(execstart='/bin/x "unterminated'),
        show_text().replace("argv[]=", "args="),
        show_text(cg="/a/../b"),
        show_text(cg="relative/path"),
    ],
)
def test_malformed_show_raises_probe_failed(text):
    r = FakeRunner([(SHOW, None, ok(text)), (PROCS, None, ok("1\n")), (SS, None, ok(""))])
    with pytest.raises(ProbeFailed) as e:
        probe_unit(r, UNIT)
    assert e.value.unit == UNIT
    assert not any(".." in " ".join(c.argv) for c in r.calls)


@pytest.mark.parametrize(
    "outcome",
    [
        Result(1, b"", b"boom"),
        Result(0, b"", b"", True),
        TargetUnreachable("h", "down"),
    ],
)
def test_show_failure_modes_raise(outcome):
    r = _reads((SHOW, None, outcome))
    with pytest.raises(ProbeFailed):
        probe_unit(r, UNIT)
    r.assert_done()


@pytest.mark.parametrize(
    "procs, ss",
    [
        (Result(1, b"", b"no"), ok("")),
        (ok("12x\n"), ok("")),
        (ok("1\n"), Result(2, b"", b"")),
        (ok("1\n"), ok("LISTEN 0\n")),
        (ok("1\n"), ok('LISTEN 0 1 *:http *:* users:(("a",pid=1,fd=1))\n')),
        (ok("1\n"), ok('LISTEN 0 1 *:\u00b2 *:* users:(("a",pid=1,fd=1))\n')),
        (ok("1\n"), Result(0, b"", b"", True)),
        (ok("1\n"), TargetUnreachable("h", "down")),
    ],
)
def test_port_probe_failures_raise(procs, ss):
    r = _reads((SHOW, None, ok(show_text())), (PROCS, None, procs), (SS, None, ss))
    with pytest.raises(ProbeFailed):
        probe_unit(r, UNIT)


def test_one_dropped_connection_does_not_fail_a_probe():
    """decision 0021 (2026-12-22): each read is sent once more after a drop, never a third
    time, and a timeout is never sent again."""
    down = TargetUnreachable("h", "down")
    script = [(SHOW, None, ok(show_text())), (PROCS, None, ok("134\n135\n")),
              (SS, None, ok(SS_ATTRIBUTED))]  # fmt: skip
    r = FakeRunner([e for a, u, res in script for e in ((a, u, down), (a, u, res))])
    assert probe_unit(r, UNIT).ports == frozenset({8080, 9090})
    r.assert_done()


def test_probes_run_as_ssh_user_with_fixed_argv():
    r = FakeRunner([(SHOW, None, ok(show_text())), (PROCS, None, ok("1\n")), (SS, None, ok(""))])
    probe_unit(r, UNIT)
    assert all(c.as_user is None for c in r.calls)


# --- health -------------------------------------------------------------

H = Health("http://127.0.0.1:8080/healthz", 200)


def curl(url=H.url):
    return [
        "curl",
        "-sS",
        "-g",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--max-time",
        "5",
        "--",
        url,
    ]


class Clock:
    def __init__(self):
        self.t = 0.0
        self.sleeps: list[float] = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


def run_health(script, **kw):
    c = Clock()
    r = FakeRunner(script)
    step, ran = check_health(r, H, sleep=c.sleep, clock=c.now, **kw)
    assert isinstance(ran, bool)
    return step, r, c


def test_health_polls_three_times_then_passes():
    script = [(curl(), None, ok("503")), (curl(), None, ok("000")), (curl(), None, ok("200"))]
    step, r, c = run_health(script)
    r.assert_done()
    assert isinstance(step, Step) and step.ok and "200" in step.detail
    assert c.sleeps == [1.0, 1.0]
    assert all(call.timeout == 10 and call.as_user is None for call in r.calls)


def test_health_never_matches_names_last_code():
    script = [(curl(), None, ok("503"))] * 10
    step, r, c = run_health(script, deadline_s=3.0)
    assert not step.ok and "503" in step.detail and "200" in step.detail
    assert len(r.calls) <= 4 and c.t <= 3.0 + 1e-9


def test_health_curl_error_text_kept_and_trimmed():
    err = Result(7, b"", b"curl: (7) " + b"x" * 500)
    step, _, _ = run_health([(curl(), None, err)] * 5, deadline_s=2.0)
    assert not step.ok and "curl: (7)" in step.detail and len(step.detail) < 400


def test_health_non_three_digit_output_is_a_failed_try():
    step, _, _ = run_health([(curl(), None, ok("<html>"))] * 5, deadline_s=1.0)
    assert not step.ok


def test_health_unreachable_try_keeps_polling():
    """decision 0021 (2026-12-22): a dropped connection is one failed try."""
    down = (curl(), None, TargetUnreachable("h", "down"))
    step, r, c = run_health([down, down, (curl(), None, ok("200"))])
    r.assert_done()
    assert step.ok and c.sleeps == [1.0, 1.0]
    step, r, c = run_health([down] * 4, deadline_s=3.0)
    r.assert_done()
    assert not step.ok and "unreachable" in step.detail and c.t <= 3.0


def test_health_timed_out_try_counts_as_failure_and_keeps_polling():
    script = [(curl(), None, Result(0, b"", b"", True)), (curl(), None, ok("200"))]
    step, _, _ = run_health(script)
    assert step.ok


def test_health_expect_matches_non_200():
    h = Health("http://127.0.0.1:1/x", 204)
    c = Clock()
    r = FakeRunner([(curl(h.url), None, ok("204"))])
    assert check_health(r, h, sleep=c.sleep, clock=c.now) == (
        Step("health", True, f"{h.url} returned 204"),
        True,
    )


def _ran(script, **kw):
    c = Clock()
    return check_health(FakeRunner(script), H, sleep=c.sleep, clock=c.now, **kw)


def test_health_curl_rc127_is_could_not_run():
    """decision 0021: curl missing is not a verdict."""
    step, ran = _ran([(curl(), None, Result(127, b"", b"curl: not found"))] * 5, deadline_s=2.0)
    assert not step.ok and ran is False


@pytest.mark.parametrize("rc", [2, 126, 127])
def test_health_usage_or_exec_errors_are_could_not_run(rc):
    _, ran = _ran([(curl(), None, Result(rc, b"", b""))] * 5, deadline_s=2.0)
    assert ran is False


def test_health_refused_until_deadline_is_a_verdict():
    """decision 0021: rc 7 until the deadline means the app is down: ran=True, not ok."""
    refused = Result(7, b"000", b"curl: (7) Failed to connect")
    step, ran = _ran([(curl(), None, refused)] * 5, deadline_s=2.0)
    assert not step.ok and ran is True


def test_health_wrong_code_is_a_verdict_and_pass_is_ran():
    assert _ran([(curl(), None, ok("503"))] * 5, deadline_s=2.0)[1] is True
    assert _ran([(curl(), None, ok("200"))])[1] is True


def test_health_runner_timeout_or_garbage_on_last_try_is_could_not_run():
    assert _ran([(curl(), None, Result(0, b"", b"", True))] * 5, deadline_s=2.0)[1] is False
    assert _ran([(curl(), None, ok("<html>"))] * 5, deadline_s=2.0)[1] is False


def test_health_unreachable_is_could_not_run():
    down = (curl(), None, TargetUnreachable("h", "down"))
    assert _ran([down] * 3, deadline_s=2.0)[1] is False


# --- preflight ----------------------------------------------------------


def probe_tool(tool):
    return ["sh", "-c", 'command -v "$1"', "sh", tool]


def test_preflight_lists_curl_missing_in_order():
    r = FakeRunner(
        [
            (probe_tool("systemctl"), None, ok("/usr/bin/systemctl\n")),
            (probe_tool("ss"), None, ok("/usr/bin/ss\n")),
            (probe_tool("curl"), None, Result(1, b"", b"")),
            (probe_tool("timeout"), None, ok("/usr/bin/timeout\n")),
            (probe_tool("cat"), None, ok("/usr/bin/cat\n")),
            (probe_tool("find"), None, ok("/usr/bin/find\n")),
        ]
    )
    assert preflight(r) == ("curl",)
    r.assert_done()


def test_preflight_all_missing_in_given_order():
    r = FakeRunner(
        [
            (probe_tool(t), None, Result(1, b"", b""))
            for t in ("systemctl", "ss", "curl", "timeout", "cat", "find")
        ]
    )
    assert preflight(r) == ("systemctl", "ss", "curl", "timeout", "cat", "find")


@pytest.mark.parametrize("outcome", [Result(0, b"", b"", True), TargetUnreachable("h", "down")])
def test_preflight_could_not_run_raises(outcome):
    with pytest.raises(ProbeFailed) as e:
        preflight(FakeRunner([(probe_tool("systemctl"), None, outcome)]))
    assert e.value.unit == "preflight"


def test_ports_known_false_when_a_listen_line_has_no_process_field():
    assert probe(show_text()).ports_known is False


def test_kernel_owned_listener_as_root_keeps_ports_known():
    """decision 0019 (2026-12-22): root sees every process, so a socket without one is the
    kernel's (an NFS server) and hides no listener of the unit."""
    st = probe(show_text(), uid="0\n")
    assert st.ports_known is True and st.ports == frozenset({8080, 9090})


def test_uid_that_cannot_be_read_is_a_failed_probe():
    """decision 0021: no answer about who asked is never "the kernel owns it"."""
    script = [(SHOW, None, ok(show_text())), (PROCS, None, ok("134\n")), (SS, None, ok(SS_TEXT))]
    with pytest.raises(ProbeFailed):
        probe_unit(FakeRunner([*script, (UID, None, Result(1, b"", b""))]), UNIT)


def test_ports_known_true_when_every_line_is_attributed():
    st = probe(show_text(), ss=SS_ATTRIBUTED)
    assert st.ports_known is True and st.ports == frozenset({8080, 9090})


def test_inactive_unit_ports_known_true():
    r = FakeRunner([(SHOW, None, ok(show_text(active="inactive", pid="0", mono="0", cg="")))])
    st = probe_unit(r, UNIT)
    assert st.ports_known is True and st.ports == frozenset()


def test_nested_cgroup_pids_are_included():
    # find ... cat prints the parent's procs, then a child cgroup's, with a blank line between
    st = probe(show_text(), procs="134\n\n135\n", ss=SS_ATTRIBUTED)
    assert st.ports == frozenset({8080, 9090})


@pytest.mark.parametrize("procs", ["12x\n", "-1\n", "1.5\n", "134 abc\n", "²\n", "١٢\n"])
def test_cgroup_procs_non_integer_output_raises(procs):
    """Final review M8: anything but a list of ASCII integers from the cgroup `find` is
    ProbeFailed (never a ValueError, never a guessed pid); ss is not run."""
    r = FakeRunner([(SHOW, None, ok(show_text())), (PROCS, None, ok(procs))])
    with pytest.raises(ProbeFailed) as ei:
        probe_unit(r, UNIT)
    assert ei.value.reason == "cgroup.procs: not a pid list"
    r.assert_done()


@pytest.mark.parametrize(
    "res, reason",
    [
        (Result(1, b"", b"find: no such file"), "cgroup.procs: rc 1"),
        (Result(-1, b"", b"", True), "cgroup.procs: timed out"),
        (TargetUnreachable("h", "down"), "cgroup.procs: unreachable"),
    ],
)
def test_cgroup_find_that_fails_raises(res, reason):
    """Final review M8: the cgroup `find` with rc != 0 (or not finishing) is ProbeFailed."""
    r = _reads((SHOW, None, ok(show_text())), (PROCS, None, res))
    with pytest.raises(ProbeFailed) as ei:
        probe_unit(r, UNIT)
    assert ei.value.reason == reason
    r.assert_done()


# --- output cap (decision 0021) ------------------------------------------

BIG = Result(0, b"x", b"", False, True)


def test_overflowing_show_raises_probe_failed():
    with pytest.raises(ProbeFailed, match="larger than the cap"):
        probe_unit(FakeRunner([(SHOW, None, BIG)]), UNIT)


def test_overflowing_ss_raises_probe_failed():
    r = FakeRunner([(SHOW, None, ok(show_text())), (PROCS, None, ok("1\n")), (SS, None, BIG)])
    with pytest.raises(ProbeFailed, match="larger than the cap"):
        probe_unit(r, UNIT)


def test_health_overflow_is_could_not_run():
    step, ran = _ran([(curl(), None, BIG)] * 5, deadline_s=2.0)
    assert not step.ok and ran is False and "larger than the cap" in step.detail


def test_preflight_overflow_raises_probe_failed():
    with pytest.raises(ProbeFailed, match="larger than the cap"):
        preflight(FakeRunner([(probe_tool("systemctl"), None, BIG)]))
