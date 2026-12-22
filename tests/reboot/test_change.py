# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The reboot change (autohotfix/reboot/change.py, decisions 0028, 0031, 0049): install the
pending reboot_work packages, `systemctl reboot`, wait for a new boot id, verify, and boot the
previous kernel once through GRUB when a new kernel fails verify.

Every seam (`RebootFns`) and every runner call is scripted in ONE ordered list: an
unexpected call, or a call out of order, fails the test. The clock is fake; nothing
contacts a host or the network."""

from __future__ import annotations

from dataclasses import replace

import pytest

from autohotfix.apt.apply import WriteRefused
from autohotfix.apt.parse import AptUpgrade
from autohotfix.apt.preview import AptRow
from autohotfix.config.model import (
    Apt,
    Breaker,
    Config,
    Cve,
    Global,
    Health,
    Host,
    Hypervisor,
    Pickup,
    Unit,
    Windows,
)
from autohotfix.engine._rollback_flow import hold_reason
from autohotfix.engine._run_reboot_plan import RebootNeed
from autohotfix.hypervisor.base import NetTaken
from autohotfix.lanes.result import LaneResult, RollbackResult, Step
from autohotfix.pickup.probe import UnitState
from autohotfix.pickup.run import PickupResult
from autohotfix.reboot._wait import SETTLE_ARGV
from autohotfix.reboot.change import (
    KIND,
    LANE,
    NO_FALLBACK,
    POLL_S,
    REBOOT_ARGV,
    UP_TIMEOUT_S,
    reboot_host,
)
from autohotfix.reboot.facts import BootFacts, BootProbeFailed
from autohotfix.reboot.fns import RebootFns
from autohotfix.reboot.grub_read import GrubView
from autohotfix.stale.detect import StaleProbeFailed, StaleScan
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable
from tests.reboot.test_grub import DEBIAN13, U

K1 = "6.12.48+deb13-amd64"  # running, known good
K2 = "6.12.57+deb13-amd64"  # the new kernel
ENTRY = f"gnulinux-advanced-{U}>gnulinux-{K1}-advanced-{U}"
QEMU = Hypervisor("proxmox", "lab", 101, "pve1", "qemu", "snapshot", None)
APP = Unit("app.service", Pickup("restart", None, None), "/bin/true", (), None)
ACTIVE = UnitState("loaded", "active", 100, 5, ("/usr/bin/app",), frozenset({8080}))
DOWN = replace(ACTIVE, active="failed", main_pid=0, ports=frozenset())
NET = NetTaken("snapshot", "ahf-20261126-0300-t1", "pve1/101", False)
GRUB = GrubView(DEBIAN13, True, "")
CALM_SCAN = StaleScan({}, ())


def _host(**kw) -> Host:
    base = Host(
        id="web1", addr="192.0.2.10", ssh_user="autohotfix", sudo=True, os="debian13",
        approved=True, paused_until=None,
        windows=Windows((("10:00", "14:00"),), (("03:00", "05:00"),), "UTC"),
        reboot="allowed", reboot_group=None, hypervisor=QEMU,
        apt=Apt(True, (), ()), trees=(), units=(APP,), web=(), low_risk_during_watch=False,
    )  # fmt: skip
    return replace(base, **kw)


def _cfg(host: Host) -> Config:
    return Config(1, 1, "op", "2026-11-23T00:00:00+00:00", Global(24, Breaker(3, 10), (), 24, 1, Cve(True, "https://api.osv.dev")),
                  (host,))  # fmt: skip


def _pkg(name="linux-image-6.12.57+deb13-amd64", units=()):
    up = AptUpgrade(name, "1.0-1", "1.0-2", "amd64", "debian", name)
    return AptRow(up, "reboot_work", f"{name} needs a reboot", "/var/cache/x/a.deb", (), units)


def _need(pkgs=None, reasons=("packages that need a reboot",)) -> RebootNeed:
    pkgs = (_pkg(),) if pkgs is None else pkgs
    return RebootNeed("web1", tuple(reasons), tuple(pkgs), "reboot", "; ".join(reasons))


def _facts(running=K1, boot="boot-1", required=False, newest=K1):
    return BootFacts(running, boot, required, newest)


def _lane(outcome="passed", sent=True, steps=None) -> LaneResult:
    return LaneResult(
        outcome, True, None,
        steps or (Step("apt-get install", outcome == "passed", "" if outcome == "passed"
                       else "rc 100: boom"),),
        ("/var/cache/x/a.deb",), (), install_sent=sent, before={"x": "1.0-1"},
        write_sent=sent, pkg_snapshot={"x": "1.0-1\tii"},
    )  # fmt: skip


def _pick(ok=True, unit="app.service"):
    return PickupResult(
        unit, ok, True, False, (Step("unit", ok, "" if ok else "ActiveState=failed"),)
    )


class Rig:
    """One ordered script for every seam and runner call; `sleep`/`clock` are fake."""

    def __init__(self, seq, net=NET):
        self.seq = list(seq)
        self.order: list[str] = []
        self.t = 0.0
        self.net = net
        self.applied_rows = None
        self.errors: list[str] = []
        self.facts_kw: list = []
        self.missing: str | None = None  # what the rollback-copy check reports (ruling S)
        self.checked: list = []
        runs = [(s[1][0], None, s[1][1]) for s in self.seq if s[0] == "run"]
        self.fake = FakeRunner(runs)

    # the runner: argv checked by FakeRunner, order by the shared script
    def run(self, argv, **kw):
        self._next("run")
        try:
            return self.fake.run(argv, **kw)
        except AssertionError as e:  # a wrong argv: recorded, whatever the code catches
            self.errors.append(str(e))
            raise

    def _next(self, name):
        self.order.append(name)
        want = self.seq[0][0] if self.seq else None
        if want != name:  # recorded: the code under test may catch the AssertionError
            self.errors.append(f"expected {want}, got {name} (order {self.order})")
            raise AssertionError(self.errors[-1])
        return self.seq.pop(0)[1]

    def _seam(self, name):
        def call(*a, **k):
            if name == "facts":
                self.facts_kw.append(k.get("kernel"))
            out = self._next(name)
            if callable(out):
                out = out(*a, **k)
            if isinstance(out, BaseException):
                raise out
            return out

        return call

    def _apply(self, runner, rows, tag, on_write_start):
        out = self._next("apply")
        self.applied_rows = list(rows)
        if out == "refuse_before_hook":
            return _lane("did_not_run", sent=False, steps=(Step("change closure", False, "x"),))
        on_write_start()  # apply_apt calls the hook right before the install
        if isinstance(out, BaseException):
            raise out
        return out

    def fns(self) -> RebootFns:
        return RebootFns(facts=self._seam("facts"), read_grub=self._seam("read_grub"),
                         apply=self._apply, rollback=self._seam("rollback"),
                         pickup=self._seam("pickup"), probe=self._seam("probe"),
                         scan=self._seam("scan"), copies=self._copies)  # fmt: skip

    def _copies(self, runner, packages):
        if getattr(self, "fns_copies", None):
            return self.fns_copies(runner, packages)
        self.checked.append([a.rollback_deb for a in packages])
        return self.missing

    def on_write_start(self):
        self.order.append("on_write_start")
        return self.net

    def sleep(self, s):
        self.t += s

    def clock(self):
        return self.t

    def go(self, host=None, need=None, on_write_start=None):
        host = host or _host()
        res = reboot_host(self, _cfg(host), host, need or _need(), "t1",
                          on_write_start or self.on_write_start, self.fns(), self.sleep,
                          self.clock)  # fmt: skip
        assert self.errors == [], self.errors
        assert self.seq == [], f"scripted calls not made: {self.seq}"
        self.fake.assert_done()
        return res


def _pre(facts=None, grub=True):
    s = [("facts", facts or _facts()), ("probe", ACTIVE)]
    return s + ([("read_grub", GRUB)] if grub else [])


def _up(boot="boot-2", running=K2, required=False):
    return ("facts", _facts(running, boot, required, None))


SETTLED = ("run", (SETTLE_ARGV, Result(0, b"running\n", b"")))


def _reboot(outcome=None):
    return ("run", (REBOOT_ARGV, outcome or TargetUnreachable("web1", "closed")))


def test_constants():
    """decision 0049 rule 5: wait up to 900 s, polling every 5 s; lane reboot; rule 9 kind."""
    assert (UP_TIMEOUT_S, POLL_S, LANE, KIND) == (900.0, 5.0, "reboot", "change_reboot")
    assert REBOOT_ARGV == ["systemctl", "reboot"]


def test_missing_rollback_copy_refuses_before_any_write():
    """ruling S (decisions 0028, 0049): the precheck proves every package's rollback copy is
    on the host before any write; a missing one is did_not_run, no hook, no install."""
    r = Rig([("facts", _facts()), ("probe", ACTIVE)])
    r.missing = "rollback copy missing: /var/cache/x/a.deb"
    res = r.go()
    assert (res.outcome, res.refused) == ("did_not_run", r.missing)
    assert "on_write_start" not in r.order and "apply" not in r.order
    assert r.checked == [["/var/cache/x/a.deb"]]


def test_unknown_listener_owners_refuse_before_any_write():
    """decisions 0019, 0021 (2026-12-22): a unit whose port check could not run after the
    reboot is not rebooted; `ports: []` turns that check off."""
    blind = replace(ACTIVE, ports_known=False)
    r = Rig([("facts", _facts()), ("probe", blind)])
    res = r.go()
    assert res.outcome == "did_not_run" and "listener owners unknown" in res.refused
    assert "on_write_start" not in r.order and "apply" not in r.order
    r = Rig([("facts", _facts()), ("probe", blind)])
    r.missing = "past the unit probes"
    assert r.go(_host(units=(replace(APP, ports=()),))).refused == r.missing


def test_reboot_work_package_without_copy_is_needs_you():
    """decision 0049 ruling S: a package with no RECORDED copy needs a person to re-plan
    (needs_you, nothing sent); a recorded copy missing on disk stays a plain did_not_run."""
    from autohotfix.reboot.copies import missing_copy

    pkg = replace(_pkg(), rollback_deb=None)
    want = f"no rollback copy was recorded for {pkg.up.qualified}; re-run the plan"
    r = Rig([("facts", _facts()), ("probe", ACTIVE)])
    r.fns_copies = lambda runner, packages: missing_copy(FakeRunner([]), packages)
    res = r.go(need=_need((pkg,)))
    assert (res.outcome, res.refused, res.needs_you) == ("did_not_run", want, want)
    assert "on_write_start" not in r.order and "apply" not in r.order


def test_rollback_copy_check_argv():
    """ruling S: `test -f <copy>` (argv list) per package; rc 1 names the missing copy; any
    other answer raises (the precheck's did_not_run)."""
    from autohotfix.reboot.copies import missing_copy

    a, b = _pkg(), replace(_pkg("linux-image-amd64"), rollback_deb="/var/cache/x/b.deb")
    ok = Result(0, b"", b"")
    r = FakeRunner([(["test", "-f", "/var/cache/x/a.deb"], None, ok),
                    (["test", "-f", "/var/cache/x/b.deb"], None, ok)])  # fmt: skip
    assert missing_copy(r, (a, b)) is None
    r.assert_done()
    r = FakeRunner([(["test", "-f", "/var/cache/x/a.deb"], None, Result(1, b"", b""))])
    assert missing_copy(r, (a, b)) == "rollback copy missing: /var/cache/x/a.deb"
    assert missing_copy(FakeRunner([]), (replace(a, rollback_deb=None),)) == (
        f"no rollback copy was recorded for {a.up.qualified}; re-run the plan")  # fmt: skip
    r = FakeRunner([(["test", "-f", "/var/cache/x/a.deb"], None, Result(2, b"", b"x"))])
    with pytest.raises(RuntimeError, match="rc 2"):
        missing_copy(r, (a,))


def test_happy_path_new_kernel():
    """decisions 0031, 0049: precheck -> on_write_start -> install -> `systemctl reboot`
    (unreachable counts as sent) -> the old boot id twice, then a new one -> verify ->
    passed with every check run."""
    r = Rig([*_pre(), ("apply", _lane()), ("facts", _facts(newest=K2, required=True)),
             ("read_grub", GRUB), _reboot(), ("facts", _facts()), ("facts", _facts()), _up(), SETTLED,
             ("pickup", _pick()), ("scan", CALM_SCAN)])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.all_checks_ran, res.rollback, res.host_hold) == (
        "passed", True, "not_needed", False)  # fmt: skip
    assert r.order.index("on_write_start") < r.order.index("run")
    assert r.order[:5] == ["facts", "probe", "read_grub", "apply", "on_write_start"]
    # ruling C: the reboot_work rows go to apply_apt as `auto` copies, exactly that set
    assert [(a.up.name, a.status) for a in r.applied_rows] == [(_pkg().up.name, "auto")]
    assert r.t == 3 * POLL_S
    # the precheck and post-install reads need the newest kernel; the wait polls do not
    assert r.facts_kw == [True, True, False, False, False]
    names = [s.name for s in res.lane.steps]
    assert "kernel" in names and "reboot-required" in names and "stale core units" in names
    assert res.lane.write_sent is True and res.lane.decision.reason == LANE


@pytest.mark.parametrize("grub,why", [
    (GrubView(DEBIAN13, False, "grub-reboot is not installed"), "grub-reboot"),
    (GrubView(None, False, "no /boot/grub/grub.cfg"), "grub.cfg"),
    (GrubView(DEBIAN13.replace("6.12.48", "6.12.40"), True, ""), "no entry"),
])  # fmt: skip
def test_no_fallback_needs_you_before_any_write(grub, why):
    """decision 0049 rule 7: a new kernel will boot and the previous-kernel fallback is not
    possible: needs_you with the 0049 text, before any write (no on_write_start, no install)."""
    r = Rig([("facts", _facts()), ("probe", ACTIVE), ("read_grub", grub)])
    res = r.go()
    assert (res.outcome, res.refused, res.all_checks_ran) == ("did_not_run", NO_FALLBACK, True)
    assert (
        NO_FALLBACK == "no previous-kernel fallback (GRUB next_entry not available); reboot by hand"
    )
    assert "on_write_start" not in r.order and "apply" not in r.order
    assert why in " ".join(s.detail for s in res.lane.steps)


def test_fallback_precheck_without_packages_when_running_is_not_newest():
    """decision 0049 rule 7: running != newest (installed earlier) also needs the fallback;
    the refusal comes before on_write_start."""
    r = Rig([("facts", _facts(newest=K2)), ("probe", ACTIVE),
             ("read_grub", GrubView(DEBIAN13, False, "no usable /boot/grub/grubenv"))])  # fmt: skip
    res = r.go(need=_need(pkgs=(), reasons=("running kernel is not the newest",)))
    assert res.refused == NO_FALLBACK and "on_write_start" not in r.order


@pytest.mark.parametrize("fail", ["facts", "probe", "read_grub"])
def test_precheck_probe_failure_is_did_not_run(fail):
    """decision 0021: a precheck read that could not run is did_not_run, never a write."""
    boom = BootProbeFailed("unreachable")
    seq = {"facts": [("facts", boom)],
           "probe": [("facts", _facts()), ("probe", RuntimeError("ss: gone"))],
           "read_grub": [("facts", _facts()), ("probe", ACTIVE), ("read_grub", boom)]}[fail]  # fmt: skip
    r = Rig(seq)
    res = r.go()
    assert (res.outcome, res.all_checks_ran) == ("did_not_run", False)
    assert "on_write_start" not in r.order


def test_net_refused_is_did_not_run_before_write():
    """decisions 0047, 0048: the net could not be taken: nothing sent, refused_before_write."""

    def refuse():
        raise WriteRefused("safety net snapshot not taken: busy")

    r = Rig([*_pre(grub=False)])
    need = _need(pkgs=(), reasons=("/var/run/reboot-required is present",))
    res = r.go(need=need, on_write_start=refuse)
    assert (res.outcome, res.refused_before_write) == ("did_not_run", True)
    assert "run" not in r.order


def test_install_failure_rolls_back_no_reboot():
    """decisions 0028, 0049 rule 5: a failed install rolls the apt change back and does not
    reboot (no `systemctl reboot` is scripted: sending it would fail the test)."""
    rb = RollbackResult(True, True, (Step("versions restored", True, ""),))
    r = Rig([*_pre(), ("apply", _lane("failed")), ("rollback", rb)])
    res = r.go()
    assert (res.outcome, res.rollback, res.host_hold) == ("failed", "ok", False)
    assert "run" not in r.order


def test_expected_kernel_is_the_post_install_newest():
    """decision 0049 rule 5: the expected kernel is `newest` read AFTER the install (the
    install changes it); booting the pre-install newest fails the kernel check."""
    r = Rig([*_pre(), ("apply", _lane()), ("facts", _facts(newest=K2)), ("read_grub", GRUB),
             _reboot(), _up(running=K1), SETTLED, ("pickup", _pick()), ("scan", CALM_SCAN)])  # fmt: skip
    res = r.go()
    k = next(s for s in res.lane.steps if s.name == "kernel")
    assert not k.ok and K2 in k.detail and res.outcome == "failed"
    # booted the old kernel: no NEW kernel booted, so no GRUB fallback; held for a person
    assert res.host_hold is True and "grub-reboot" not in str(r.fake.calls)


def test_pinned_host_expects_running():
    """decision 0049: a host whose kernel did not move (newest after install == running)
    expects the running kernel; no post-install GRUB read is needed."""
    r = Rig([*_pre(), ("apply", _lane()), ("facts", _facts(newest=K1, required=True)),
             _reboot(Result(0, b"", b"")), _up(running=K1), SETTLED, ("pickup", _pick()),
             ("scan", CALM_SCAN)])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.all_checks_ran) == ("passed", True)


def test_post_install_fallback_gone_rolls_back_without_reboot():
    """decision 0049 rule 7: the install rewrote grub.cfg and the running kernel's entry is
    gone: roll the install back, never reboot."""
    rb = RollbackResult(True, True, ())
    r = Rig([*_pre(), ("apply", _lane()), ("facts", _facts(newest=K2)),
             ("read_grub", GrubView(DEBIAN13.replace("6.12.48", "6.12.40"), True, "")),
             ("rollback", rb)])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.rollback) == ("failed", "ok") and "run" not in r.order


def test_post_install_facts_unreadable_rolls_back():
    """decision 0021: the expected kernel cannot be known: roll back, do not reboot."""
    rb = RollbackResult(True, True, ())
    r = Rig([*_pre(), ("apply", _lane()), ("facts", BootProbeFailed("timed out")),
             ("rollback", rb)])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.all_checks_ran, res.rollback) == ("failed", False, "ok")


def test_reboot_rc1_rolls_back():
    """decision 0049 rule 5: `systemctl reboot` rc 1 is not sent: no reboot is assumed, the
    installed packages are rolled back, failed (and so needs-human)."""
    rb = RollbackResult(False, True, (Step("versions restored", False, "x is 1.0-2"),))
    r = Rig([*_pre(), ("apply", _lane()), ("facts", _facts(newest=K2)), ("read_grub", GRUB),
             _reboot(Result(1, b"", b"Failed to reboot: access denied")),
             ("rollback", rb)])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.rollback, res.host_hold) == ("failed", "failed", True)
    assert "facts" not in r.order[r.order.index("run") :]  # no wait


def test_reboot_timeout_counts_as_sent():
    """decision 0049 rule 5: a timed-out `systemctl reboot` is sent: the change waits."""
    r = Rig([*_pre(grub=False), _reboot(Result(124, b"", b"", timed_out=True)), _up(running=K1), SETTLED,
             ("pickup", _pick()), ("scan", CALM_SCAN)])  # fmt: skip
    res = r.go(need=_need(pkgs=(), reasons=("/var/run/reboot-required is present",)))
    assert res.outcome == "passed"


def test_host_never_returns_holds_and_keeps_net():
    """decision 0049 rule 8 (review focus 3): no new boot id within 900 s is failed,
    all_checks_ran false, a host hold, the net kept, and the reason names the revert command.
    Unreachable answers and same-id answers both keep waiting until the deadline."""
    polls = int(UP_TIMEOUT_S / POLL_S)
    waits = [("facts", BootProbeFailed("unreachable") if i % 2 else _facts())
             for i in range(polls)]  # fmt: skip
    r = Rig([*_pre(), ("apply", _lane()), ("facts", _facts(newest=K2)), ("read_grub", GRUB),
             _reboot(), *waits])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.all_checks_ran, res.host_hold) == ("failed", False, True)
    assert r.t == pytest.approx(UP_TIMEOUT_S)
    revert = f"autohotfix revert show --host web1 --snapshot {NET.ref}"
    assert any(revert in s.detail for s in res.rollback_steps)
    assert revert in hold_reason(res.rollback_steps)  # the hold row's reason names it
    assert "rollback" not in r.order  # the net is kept: nothing is undone or pruned here


def test_never_returns_without_a_known_net_still_names_the_command():
    """decision 0049 rule 8: when on_write_start does not hand back the net, the reason still
    names the revert command and the change tag that recorded the net."""
    waits = [("facts", BootProbeFailed("unreachable"))] * int(UP_TIMEOUT_S / POLL_S)
    r = Rig([*_pre(grub=False), _reboot(), *waits], net=None)
    res = r.go(need=_need(pkgs=(), reasons=("/var/run/reboot-required is present",)))
    detail = " ".join(s.detail for s in res.rollback_steps)
    assert "autohotfix revert show --host web1 --snapshot" in detail and "t1" in detail


def test_verify_fails_uses_grub_fallback():
    """decisions 0028, 0049 rule 6: a NEW kernel booted and verify failed: `grub-reboot
    <entry>` for the previous kernel, reboot, wait, verify that kernel and the units ->
    failed (needs-human), rollback ok, no hold."""
    r = Rig([*_pre(), ("apply", _lane()), ("facts", _facts(newest=K2)), ("read_grub", GRUB),
             _reboot(), _up(), SETTLED, ("pickup", _pick(ok=False)), ("probe", DOWN), ("scan", CALM_SCAN),
             ("run", (["grub-reboot", ENTRY], Result(0, b"", b""))), _reboot(),
             _up(boot="boot-2"), _up(boot="boot-3", running=K1), SETTLED, ("pickup", _pick())])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.rollback, res.host_hold, res.all_checks_ran) == (
        "failed", "ok", False, True)  # fmt: skip
    assert r.fake.calls[2].argv == ["grub-reboot", ENTRY]  # after reboot and settle
    assert any(s.name == "fallback kernel" and s.ok for s in res.rollback_steps)


@pytest.mark.parametrize("how", ["grub-reboot rc", "never back", "wrong kernel"])
def test_fallback_fails_holds(how):
    """decisions 0026, 0049 rule 6: the fallback itself failing or never answering holds."""
    head = [*_pre(), ("apply", _lane()), ("facts", _facts(newest=K2)), ("read_grub", GRUB),
            _reboot(), _up(), SETTLED, ("pickup", _pick(ok=False)), ("probe", DOWN), ("scan", CALM_SCAN)]  # fmt: skip
    grub_ok = ("run", (["grub-reboot", ENTRY], Result(0, b"", b"")))
    tail = {
        "grub-reboot rc": [("run", (["grub-reboot", ENTRY], Result(1, b"", b"no grubenv")))],
        "never back": [grub_ok, _reboot(),
                       *[_up(boot="boot-2")] * int(UP_TIMEOUT_S / POLL_S)],
        "wrong kernel": [grub_ok, _reboot(), _up(boot="boot-3"), SETTLED, ("pickup", _pick())],
    }[how]  # fmt: skip
    res = Rig(head + tail).go()
    assert (res.outcome, res.rollback, res.host_hold) == ("failed", "failed", True)
    if how == "never back":
        assert res.all_checks_ran is False
        assert any("autohotfix revert show" in s.detail for s in res.rollback_steps)


def test_reboot_required_only_needs_no_fallback():
    """decision 0049 rule 7: no new kernel will boot (only reboot-required): no GRUB read,
    no install, the reboot goes ahead."""
    r = Rig([*_pre(grub=False), ("run", (REBOOT_ARGV, Result(0, b"", b""))), _up(running=K1), SETTLED,
             ("pickup", _pick()), ("scan", CALM_SCAN)])  # fmt: skip
    res = r.go(need=_need(pkgs=(), reasons=("/var/run/reboot-required is present",)))
    assert (res.outcome, res.all_checks_ran) == ("passed", True)
    assert r.order[:3] == ["facts", "probe", "on_write_start"]


def test_unit_inactive_after_reboot_fails():
    """decisions 0031, 0049 rule 5: a unit active before the reboot that is not active
    after it fails the change; with no new kernel booted there is no fallback: held."""
    r = Rig([*_pre(grub=False), _reboot(), _up(running=K1), SETTLED, ("pickup", _pick(ok=False)), ("probe", DOWN),
             ("scan", CALM_SCAN)])  # fmt: skip
    res = r.go(need=_need(pkgs=(), reasons=("/var/run/reboot-required is present",)))
    assert (res.outcome, res.host_hold, res.rollback) == ("failed", True, "failed")
    assert not res.pickups[0].ok


def test_unconfigured_shipped_unit_must_be_active_again():
    """decision 0049 rule 5: a unit a package ships, not in config, active before, must be
    active after (probed)."""
    pkg = _pkg("intel-microcode", units=("thermald.service",))
    r = Rig([("facts", _facts()), ("probe", ACTIVE), ("probe", ACTIVE), ("apply", _lane()),
             ("facts", _facts()), _reboot(), _up(running=K1), SETTLED, ("pickup", _pick()),
             ("probe", replace(ACTIVE, active="inactive")), ("scan", CALM_SCAN)])  # fmt: skip
    res = r.go(need=_need(pkgs=(pkg,)))
    step = next(s for s in res.lane.steps if s.name == "thermald.service: active")
    assert not step.ok and res.outcome == "failed"


def test_core_unit_still_stale_fails():
    """decisions 0037, 0049 rule 5: a stale core unit (or pid 1) after the reboot fails."""
    stale = StaleScan({"dbus.service": ("/usr/lib/x/libssl.so.3",)}, ())
    r = Rig([*_pre(grub=False), _reboot(), _up(running=K1), SETTLED, ("pickup", _pick()),
             ("scan", stale)])  # fmt: skip
    res = r.go(need=_need(pkgs=(), reasons=("core services hold deleted libraries",)))
    step = next(s for s in res.lane.steps if s.name == "stale core units")
    assert not step.ok and "dbus.service" in step.detail and res.outcome == "failed"


def test_reboot_required_still_present_fails():
    """decision 0049 rule 5: reboot-required must be gone after the reboot."""
    r = Rig([*_pre(grub=False), _reboot(), _up(running=K1, required=True), SETTLED, ("pickup", _pick()),
             ("scan", CALM_SCAN)])  # fmt: skip
    res = r.go(need=_need(pkgs=(), reasons=("/var/run/reboot-required is present",)))
    assert res.outcome == "failed"


def test_scan_that_cannot_run_is_never_a_pass():
    """decision 0021: a verify check that could not run makes all_checks_ran false."""
    r = Rig([*_pre(grub=False), _reboot(), _up(running=K1), SETTLED, ("pickup", _pick()),
             ("scan", StaleProbeFailed("timed out"))])  # fmt: skip
    res = r.go(need=_need(pkgs=(), reasons=("/var/run/reboot-required is present",)))
    assert (res.outcome, res.all_checks_ran) == ("failed", False)


def test_health_comes_from_config():
    """decision 0019: a configured unit's verify gets its health URLs and port allowlist."""
    app = replace(APP, health=(Health("http://127.0.0.1:8080/healthz", 200),), ports=(8080,))
    seen = {}

    def pick(runner, plan, owner, before, health, **kw):
        seen.update(plan=plan, health=health, kw=kw)
        return _pick()

    r = Rig([*_pre(grub=False), _reboot(), _up(running=K1), SETTLED, ("pickup", pick),
             ("scan", CALM_SCAN)])  # fmt: skip
    r.go(host=_host(units=(app,)),
         need=_need(pkgs=(), reasons=("/var/run/reboot-required is present",)))  # fmt: skip
    assert seen["plan"].action == "none" and seen["health"] == app.health
    assert seen["kw"]["check_ports"] is True and seen["kw"]["ports"] == (8080,)


def test_wrong_need_is_a_caller_error():
    """A need of another kind or host is a ValueError, before any runner call."""
    r = Rig([])
    with pytest.raises(ValueError):
        r.go(need=replace(_need(), kind="restart_ct"))


def _new_kernel_head():
    return [*_pre(), ("apply", _lane()), ("facts", _facts(newest=K2)), ("read_grub", GRUB),
            _reboot(), _up()]  # fmt: skip


def test_new_kernel_scan_cannot_run_holds_without_fallback():
    """ruling N, decision 0021: the new kernel booted, the units are fine, but the stale scan
    could not run: no determinate failure, so no grub-reboot and no second reboot; held."""
    r = Rig([*_new_kernel_head(), SETTLED, ("pickup", _pick()),
             ("scan", StaleProbeFailed("timed out"))])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.all_checks_ran, res.host_hold) == ("failed", False, True)
    assert all(c.argv[0] != "grub-reboot" for c in r.fake.calls)
    assert "no determinate failure" in hold_reason(res.rollback_steps)


def test_settle_timeout_holds_without_fallback():
    """ruling N: systemd never finished booting within the 900 s budget: could not settle,
    the unit and stale checks are not run, held, no grub-reboot."""
    left = UP_TIMEOUT_S - POLL_S  # the first poll found the new boot
    tries = int(left / POLL_S)
    busy = [("run", (SETTLE_ARGV, Result(124, b"", b"", timed_out=True)))] * tries
    r = Rig([*_new_kernel_head(), *busy])
    res = r.go()
    assert (res.outcome, res.all_checks_ran, res.host_hold) == ("failed", False, True)
    assert r.t == pytest.approx(UP_TIMEOUT_S)
    step = next(s for s in res.lane.steps if s.name == "settled")
    assert not step.ok and "could not settle" in step.detail
    assert "pickup" not in r.order and "scan" not in r.order


def test_settle_other_state_is_could_not_settle():
    """ruling N: an answer other than running/degraded (here maintenance) cannot settle."""
    r = Rig([*_new_kernel_head(), ("run", (SETTLE_ARGV, Result(1, b"maintenance\n", b"")))])
    res = r.go()
    assert (res.outcome, res.host_hold) == ("failed", True) and "pickup" not in r.order


def test_settle_polls_through_unreachable_and_degraded_counts():
    """ruling N: unreachable while sshd restarts polls again; `degraded` is settled (the unit
    checks then decide)."""
    r = Rig([*_new_kernel_head(), ("run", (SETTLE_ARGV, TargetUnreachable("web1", "refused"))),
             ("run", (SETTLE_ARGV, Result(1, b"degraded\n", b""))), ("pickup", _pick()),
             ("scan", CALM_SCAN)])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.all_checks_ran) == ("passed", True)


def test_determinate_unit_failure_still_falls_back():
    """ruling N, decision 0049 rule 6: a unit that is down after the settle is determinate:
    the fallback runs; afterwards the person is told the new kernel is still the default."""
    r = Rig([*_new_kernel_head(), SETTLED, ("pickup", _pick(ok=False)), ("probe", DOWN), ("scan", CALM_SCAN),
             ("run", (["grub-reboot", ENTRY], Result(0, b"", b""))), _reboot(),
             _up(boot="boot-3", running=K1), SETTLED, ("pickup", _pick())])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.rollback, res.host_hold) == ("failed", "ok", False)
    note = next(s for s in res.rollback_steps if s.name == "next reboot")
    assert f"remove or hold {_pkg().up.qualified} before the next reboot" in note.detail


def test_no_fallback_sets_the_needs_you_field():
    """ruling O, decision 0049 rule 7: the refusal is typed: `needs_you` carries the text."""
    r = Rig([("facts", _facts()), ("probe", ACTIVE),
             ("read_grub", GrubView(None, False, "the host boots through systemd-boot"))])  # fmt: skip
    res = r.go()
    assert res.needs_you == NO_FALLBACK == res.refused and res.outcome == "did_not_run"


def test_other_refusals_have_no_needs_you():
    """ruling O: a plain did_not_run (a probe that could not run) is not needs_you."""
    res = Rig([("facts", BootProbeFailed("unreachable"))]).go()
    assert res.outcome == "did_not_run" and res.needs_you is None


@pytest.mark.parametrize("net,want", [
    (NET, f"`autohotfix revert show --host web1 --snapshot {NET.ref}`"),
    (replace(NET, incomplete=True),
     f"`autohotfix revert show --host web1 --snapshot {NET.ref}` (incomplete)"),
])  # fmt: skip
def test_hold_names_the_real_snapshot(net, want):
    """ruling O, decision 0049 rule 8: the net `on_write_start` returned names the exact ref
    in the hold reason, marked "(incomplete)" when the take was incomplete."""
    waits = [("facts", BootProbeFailed("unreachable"))] * int(UP_TIMEOUT_S / POLL_S)
    r = Rig([*_pre(grub=False), _reboot(), *waits], net=net)
    res = r.go(need=_need(pkgs=(), reasons=("/var/run/reboot-required is present",)))
    assert want in hold_reason(res.rollback_steps)


@pytest.mark.parametrize("why", ["health http://127.0.0.1:8080/healthz: 503",
                                 "ports not listening: 8080"])  # fmt: skip
def test_unit_active_but_not_serving_holds_without_fallback(why):
    """ruling N (round 2): after the settle the unit is ACTIVE but a health URL fails or a
    listener is missing: a failure (ok false), but not determinate: held, no grub-reboot."""
    serving = PickupResult("app.service", False, True, False, (Step("unit", False, why),))
    r = Rig([*_new_kernel_head(), SETTLED, ("pickup", serving), ("probe", ACTIVE),
             ("scan", CALM_SCAN)])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.host_hold, res.rollback) == ("failed", True, "failed")
    assert all(c.argv[0] != "grub-reboot" for c in r.fake.calls)


def test_unit_inactive_after_settle_still_falls_back():
    """ruling N (round 2): ActiveState not active after the verify window is determinate:
    the fallback runs."""
    r = Rig([*_new_kernel_head(), SETTLED, ("pickup", _pick(ok=False)), ("probe", DOWN),
             ("scan", CALM_SCAN), ("run", (["grub-reboot", ENTRY], Result(0, b"", b""))),
             _reboot(), _up(boot="boot-3", running=K1), SETTLED, ("pickup", _pick())])  # fmt: skip
    res = r.go()
    assert (res.outcome, res.rollback) == ("failed", "ok")
    assert "app.service: active: ActiveState=failed" in res.rollback_steps[0].detail


def test_settle_repolls_while_starting():
    """ruling N (round 2): `starting` (also initializing, offline, unknown) is polled again;
    `running` then settles."""
    states = [b"starting\n", b"initializing\n", b"offline\n", b"unknown\n", b"running\n"]
    polls = [("run", (SETTLE_ARGV, Result(1 if s != b"running\n" else 0, s, b"")))
             for s in states]  # fmt: skip
    r = Rig([*_new_kernel_head(), *polls, ("pickup", _pick()), ("scan", CALM_SCAN)])
    res = r.go()
    assert res.outcome == "passed"
    assert next(s for s in res.lane.steps if s.name == "settled").detail == "system running"


def test_cause_names_the_determinate_failure_not_the_settle():
    """ruling N (round 2): with the settle failed AND the wrong kernel, the cause is the
    kernel; the could-not-settle text gives the budget that was actually left."""
    r = Rig([*_new_kernel_head()[:-1], _up(running="6.12.99+deb13-amd64"),
             ("run", (SETTLE_ARGV, Result(1, b"maintenance\n", b""))),
             ("run", (["grub-reboot", ENTRY], Result(0, b"", b""))), _reboot(),
             _up(boot="boot-3", running=K1), SETTLED, ("pickup", _pick())])  # fmt: skip
    res = r.go()
    assert res.rollback_steps[0].detail.startswith("kernel: running 6.12.99")
    r2 = Rig(
        [
            *_new_kernel_head(),
            *[("run", (SETTLE_ARGV, Result(124, b"", b"", timed_out=True)))] * 179,
        ]
    )
    res2 = r2.go()
    settled = next(s for s in res2.lane.steps if s.name == "settled")
    assert "within 895s" in settled.detail
