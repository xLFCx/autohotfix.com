# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Service and listener probes (decision 0054 r1, r5, r6, r9)."""

from autohotfix.inventory.units import ServiceFacts, listeners, services
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

LIST = ["systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend"]
KEYS = "ExecStart,WorkingDirectory,User,MainPID,ActiveState,FragmentPath"
HEAD = ["systemctl", "show", "--no-pager", "-p", KEYS, "--"]


def _ok(out):
    return Result(0, out.encode(), b"", False, False)


def _block(name, pid=0):
    return (
        f"ExecStart={{ path=/srv/app/venv/bin/python ; argv[]=/srv/app/venv/bin/python -m app ; "
        f"ignore_errors=no }}\nWorkingDirectory=/srv/app\nUser=svc\nMainPID={pid}\n"
        f"ActiveState=active\nFragmentPath=/usr/lib/systemd/system/{name}\n"
    )


def _list(names):
    return "".join(f"{n} loaded active running x\n" for n in names)


def test_services_batches_show_calls():
    names = [f"u{i}.service" for i in range(120)]
    script = [(LIST, None, _ok(_list(names)))]
    for lo in (0, 50, 100):
        b = names[lo : lo + 50]
        script.append(([*HEAD, *b], None, _ok("\n".join(_block(n) for n in b))))
    r = FakeRunner(script)
    s = services(r)
    assert s.ok and len(s.data.services) == 120 and len(r.calls) == 4
    assert s.data.services[0] == ServiceFacts(
        "u0.service", ("/srv/app/venv/bin/python", "-m", "app"), "/srv/app", "svc", 0,
        "active", "/usr/lib/systemd/system/u0.service",
    )  # fmt: skip
    r.assert_done()


def test_service_with_odd_name_passes_as_one_argv_element():
    text = _list(["good@1.service"]) + "x;id.service loaded active running x\n$(id).service a b c\n"
    r = FakeRunner(
        [(LIST, None, _ok(text)), ([*HEAD, "good@1.service"], None, _ok(_block("good@1.service")))]
    )
    s = services(r)
    assert s.ok and [x.name for x in s.data.services] == ["good@1.service"]
    assert "skipped" in s.why and "x;id.service" in s.why
    assert s.data.skipped == ("x;id.service", "$(id).service")
    assert all(";" not in " ".join(c.argv) and "$(" not in " ".join(c.argv) for c in r.calls)


def test_not_loaded_units_are_skipped_with_a_note():
    """Lab (task 13): `list-units --all` lists a not-found unit (a dangling reference); its
    `systemctl show` has no ExecStart, which must not fail the whole services section."""
    text = _list(["app.service"]) + "auditd.service not-found inactive dead auditd.service\n"
    text += "old.service masked inactive dead old.service\n"
    r = FakeRunner(
        [(LIST, None, _ok(text)), ([*HEAD, "app.service"], None, _ok(_block("app.service")))]
    )
    s = services(r)
    assert s.ok and [x.name for x in s.data.services] == ["app.service"], s
    assert "not loaded" in s.why and "auditd.service" in s.why and "old.service" in s.why
    r.assert_done()


def test_units_with_no_or_several_execstart_do_not_fail_the_section():
    """Lab (task 13): stock Debian 13 has loaded units with no ExecStart (systemd-reboot) and
    with several (man-db, initrd-parse-etc). No ExecStart is an empty command; several are
    not read and are named in a note."""
    names = ["app.service", "systemd-reboot.service", "man-db.service"]
    none = "WorkingDirectory=\nUser=\nMainPID=0\nActiveState=inactive\nFragmentPath=/x\n"
    two = "ExecStart={ argv[]=/bin/a ; }\nExecStart={ argv[]=/bin/b ; }\n" + none
    out = "\n".join([_block("app.service"), none, two])
    r = FakeRunner([(LIST, None, _ok(_list(names))), ([*HEAD, *names], None, _ok(out))])
    s = services(r)
    assert s.ok, s
    got = {x.name: x.exec_argv for x in s.data.services}
    assert got == {"app.service": ("/srv/app/venv/bin/python", "-m", "app"),
                   "systemd-reboot.service": ()}  # fmt: skip
    assert "several ExecStart" in s.why and "man-db.service" in s.why


def _one_app(extra):
    text = _list(["app.service"]) + extra
    return FakeRunner(
        [(LIST, None, _ok(text)), ([*HEAD, "app.service"], None, _ok(_block("app.service")))]
    )


def test_not_found_but_active_unit_fails_the_section():
    """Fix round 1: a unit whose file was deleted while it runs may import a tree; skipping it
    would propose that tree with no unit, so nothing would ever restart it."""
    s = services(_one_app("gone.service not-found active running gone.service\n"))
    assert not s.ok and "gone.service" in s.why and "not-found but active" in s.why, s


def test_masked_but_active_unit_fails_the_section():
    s = services(_one_app("old.service masked active running old.service\n"))
    assert not s.ok and "old.service" in s.why and "masked but active" in s.why, s


def test_masked_inactive_unit_is_only_a_note():
    r = _one_app("old.service masked inactive dead old.service\n")
    s = services(r)
    assert s.ok and "units not loaded, not read: ['old.service']" in s.why, s
    r.assert_done()


def test_removed_unit_still_marked_failed_is_only_a_note():
    """decision 0054 r9 (2026-12-22): a package removed while its service was failed leaves
    "not-found failed": nothing runs, so the host's services can still be read."""
    r = _one_app("old.service not-found failed failed old.service\n")
    s = services(r)
    assert s.ok and [x.name for x in s.data.services] == ["app.service"], s
    assert "units not loaded, not read: ['old.service']" in s.why
    r.assert_done()


def test_short_list_units_line_fails_the_section():
    s = services(FakeRunner([(LIST, None, _ok(_list(["app.service"]) + "odd.service loaded\n"))]))
    assert not s.ok and "list-units" in s.why, s


def test_listener_maps_by_main_pid():
    svcs = (
        ServiceFacts("web.service", (), None, None, 100, "active", ""),
        ServiceFacts("off.service", (), None, None, 0, "inactive", ""),
        ServiceFacts("ssh.service", (), None, None, 1, "active", ""),
    )
    ss = (
        'LISTEN 0 128 0.0.0.0:8000 0.0.0.0:* users:(("python",pid=100,fd=3))\n'
        'LISTEN 0 128 *:22 *:* users:(("sshd",pid=1,fd=3))\n'
    )
    s = listeners(FakeRunner([(["ss", "-Htlnp"], None, _ok(ss))]), svcs)
    assert s.ok and s.data.ports == {"web.service": (8000,), "ssh.service": (22,)} and s.why == ""


def test_listener_unknown_is_shown_not_empty():
    svcs = (ServiceFacts("web.service", (), None, None, 100, "active", ""),)
    ss = "LISTEN 0 128 0.0.0.0:8000 0.0.0.0:*\n"
    s = listeners(FakeRunner([(["ss", "-Htlnp"], None, _ok(ss))]), svcs)
    assert s.ok and "port 8000" in s.why and "no process" in s.why


def test_units_probe_failure_is_section_not_crash():
    s = services(FakeRunner([(LIST, None, TargetUnreachable("x", ""))]))
    assert (s.ok, s.data) == (False, None)
    s = services(FakeRunner([(LIST, None, Result(1, b"", b"", False, False))]))
    assert not s.ok and "rc 1" in s.why
    r = FakeRunner(
        [(LIST, None, _ok(_list(["a.service"]))), ([*HEAD, "a.service"], None, _ok("garbage\n"))]
    )
    s = services(r)
    assert not s.ok and s.data is None
    s = listeners(
        FakeRunner([(["ss", "-Htlnp"], None, _ok("bad\n"))]),
        (ServiceFacts("w.service", (), None, None, 5, "active", ""),),
    )
    assert not s.ok and s.data is None


def test_listener_owned_by_child_is_flagged_not_empty():
    svcs = (ServiceFacts("web.service", (), None, None, 100, "active", ""),)
    ss = 'LISTEN 0 128 0.0.0.0:8000 0.0.0.0:* users:(("python",pid=205,fd=3))\n'
    s = listeners(FakeRunner([(["ss", "-Htlnp"], None, _ok(ss))]), svcs)
    assert s.ok and s.data.ports == {} and s.data.unattributed == ("port 8000 pid 205",)
    assert "MainPID only" in s.why and "port 8000 pid 205" in s.why


def test_unattributable_line_is_not_smeared_over_every_unit():
    svcs = (
        ServiceFacts("a.service", (), None, None, 100, "active", ""),
        ServiceFacts("b.service", (), None, None, 101, "active", ""),
    )
    ss = (
        'LISTEN 0 128 0.0.0.0:8000 0.0.0.0:* users:(("p",pid=100,fd=3))\n'
        'LISTEN 0 128 0.0.0.0:9000 0.0.0.0:* users:(("p",pid=101,fd=3))\n'
        "LISTEN 0 128 0.0.0.0:7000 0.0.0.0:*\n"
    )
    s = listeners(FakeRunner([(["ss", "-Htlnp"], None, _ok(ss))]), svcs)
    assert s.data.ports == {"a.service": (8000,), "b.service": (9000,)}
    assert s.why.count("port 7000") == 1 and "a.service" not in s.why
    assert "b.service" not in s.why


def test_second_show_batch_failure_fails_the_whole_section():
    names = [f"u{i}.service" for i in range(60)]
    r = FakeRunner(
        [
            (LIST, None, _ok(_list(names))),
            ([*HEAD, *names[:50]], None, _ok("\n".join(_block(n) for n in names[:50]))),
            ([*HEAD, *names[50:]], None, Result(1, b"", b"", False, False)),
        ]
    )
    s = services(r)
    assert (s.ok, s.data) == (False, None) and "rc 1" in s.why


def test_show_block_count_mismatch_fails():
    r = FakeRunner(
        [
            (LIST, None, _ok(_list(["a.service", "b.service"]))),
            ([*HEAD, "a.service", "b.service"], None, _ok(_block("a.service"))),
        ]
    )
    s = services(r)
    assert not s.ok and "1 blocks for 2 units" in s.why


def _ss_run(svcs, ss):
    return listeners(FakeRunner([(["ss", "-Htlnp"], None, _ok(ss))]), svcs)


def test_dual_stack_listener_is_one_port_and_unattributed_deduped():
    svcs = (ServiceFacts("w.service", (), None, None, 100, "active", ""),)
    ss = (
        'LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("n",pid=100,fd=3))\n'
        'LISTEN 0 128 [::]:80 [::]:* users:(("n",pid=100,fd=4))\n'
        'LISTEN 0 128 0.0.0.0:81 0.0.0.0:* users:(("n",pid=205,fd=3))\n'
        'LISTEN 0 128 [::]:81 [::]:* users:(("n",pid=205,fd=4))\n'
    )
    s = _ss_run(svcs, ss)
    assert s.data.ports == {"w.service": (80,)}
    assert s.data.unattributed == ("port 81 pid 205",)


def test_line_with_two_units_pids_gives_the_port_to_both():
    svcs = (
        ServiceFacts("a.service", (), None, None, 100, "active", ""),
        ServiceFacts("b.service", (), None, None, 101, "active", ""),
    )
    ss = 'LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("n",pid=100,fd=3),("n",pid=101,fd=3))\n'
    s = _ss_run(svcs, ss)
    assert s.data.ports == {"a.service": (80,), "b.service": (80,)} and s.why == ""


def test_users_field_without_pid_is_worded_as_no_pid():
    svcs = (ServiceFacts("w.service", (), None, None, 100, "active", ""),)
    s = _ss_run(svcs, 'LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("n",fd=3))\n')
    assert s.data.unattributed == ("port 80: ss showed no pid",)
    assert "pid )" not in s.why and "pid ;" not in s.why
