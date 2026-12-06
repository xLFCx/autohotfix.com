# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix reboot --host H --by --reason [--outside-window]` (decision 0049 rule 10, run
by a person): the reboot phase's per-host path for one host, outside of groups. Exit codes
0 / 1 / 2 (decision 0021). The fake reboot change and target of tests/engine/test_run_reboot.py;
no host, no hypervisor, no network."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from autohotfix import _cli_run, cli
from autohotfix.state.controls import KILL_SET
from autohotfix.state.holds import HOLD
from tests.engine.test_run import NOW, Env
from tests.engine.test_run_reboot import Rig, T, _cfgdoc, _hostdoc, _res, _SpyRig

OUTSIDE = ("03:00", "05:00")  # NOW is 12:00 UTC


@pytest.fixture
def mk(tmp_path, monkeypatch):
    made = {}

    def make(doc, rig=None):
        d = tmp_path / f"env{len(made)}"
        d.mkdir()
        e = Env(d, doc)
        e.rig = rig or Rig()
        e.extra = {}
        real = _cli_run._ctx

        def ctx(a):
            base = e.ctx()
            kw = {"make_runner": lambda h, k, kh: T(h.id), "now": lambda: NOW,
                  "fetchers": base.fetchers, "apt": base.apt, "stale": base.stale,
                  "prune": base.prune, "reboot": e.rig.fns(), "lock_timeout_s": 0.0}  # fmt: skip
            return replace(real(a), **(kw | e.extra))

        monkeypatch.setattr(_cli_run, "_ctx", ctx)
        made[d] = e
        return e

    return make


def _argv(e, *extra, by="op", reason="kernel fix"):
    out = ["reboot", "--config-dir", str(e.cfg), "--state", str(e.state), "--keys-dir",
           str(e.keys), "--known-hosts", str(e.tmp / "kh"), "--host", "web1"]  # fmt: skip
    if by is not None:
        out += ["--by", by]
    if reason is not None:
        out += ["--reason", reason]
    return out + list(extra)


def _out(capsys):
    text = capsys.readouterr().out
    assert text.count("\n") == 1
    return json.loads(text)


def test_reboot_cmd_refuses_outside_window(mk, capsys):
    """decision 0049 rule 10: outside the reboot window the command refuses (exit 2) before
    any host is contacted, and names --outside-window."""
    e = mk(_cfgdoc([_hostdoc("web1", 101, window=OUTSIDE)]))
    assert cli.main(_argv(e)) == 2
    assert e.rig.calls == [] and e.rows("change_started") == []
    assert "--outside-window" in capsys.readouterr().err


def test_reboot_cmd_outside_window_flag_recorded(mk, capsys):
    """decisions 0011, 0049 rule 10: --outside-window runs the change now; the change rows
    record it with --by and --reason."""
    e = mk(_cfgdoc([_hostdoc("web1", 101, window=OUTSIDE)]))
    assert cli.main(_argv(e, "--outside-window")) == 0
    out = _out(capsys)
    assert out["outcome"] == "passed" and [c[0] for c in e.rig.calls] == ["web1"]
    want = {"by": "op", "reason": "kernel fix", "outside_window": True}
    (start,) = e.rows("change_started")
    (ch,) = e.rows("change_reboot")
    for row in (start, ch):
        assert {k: row.payload["waivers"][k] for k in want} == want


@pytest.mark.parametrize(("by", "reason"), [(None, "why"), ("op", None), ("", "why"),
                                            ("op", "  ")])  # fmt: skip
def test_reboot_cmd_requires_by_reason(mk, capsys, by, reason):
    """decision 0011: --by and --reason are required and non-empty (exit 2, nothing runs)."""
    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    with pytest.raises(SystemExit) as ex:
        cli.main(_argv(e, by=by, reason=reason))
    assert ex.value.code == 2 and e.rig.calls == []


def test_reboot_cmd_never_refused_ask_allowed(mk, capsys):
    """decision 0049 rule 3: `never` is refused (exit 2); `ask` is allowed (the command is
    the ask)."""
    e = mk(_cfgdoc([_hostdoc("web1", 101, reboot="never")]))
    assert cli.main(_argv(e)) == 2
    assert e.rig.calls == [] and "reboot is never for this host" in capsys.readouterr().err
    e2 = mk(_cfgdoc([_hostdoc("web1", 101, reboot="ask")]))
    assert cli.main(_argv(e2)) == 0
    assert [c[0] for c in e2.rig.calls] == ["web1"] and _out(capsys)["outcome"] == "passed"


def test_reboot_cmd_honours_a_hold(mk, capsys):
    """decision 0026: a held host is not rebooted, even by a person (exit 2)."""
    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    e.append(HOLD, "web1", {"host": "web1", "tag": "t1", "reason": "verify first"})
    assert cli.main(_argv(e)) == 2
    out = _out(capsys)
    assert e.rig.calls == [] and out["row"]["status"] == "held"


def test_reboot_cmd_honours_kill_switch_and_needs_human(mk, capsys):
    """decisions 0023, 0034: the kill switch and an open needs-human on tree reboot refuse."""
    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    e.append(KILL_SET, None, {"by": "op", "reason": "incident"})
    assert cli.main(_argv(e)) == 2
    assert e.rig.calls == [] and _out(capsys)["row"]["status"] == "kill_switch"
    e2 = mk(_cfgdoc([_hostdoc("web1", 101)]))
    e2.append("change_reboot", "web1", {"outcome": "failed", "mode": "apply", "tag": "t0",
                                        "tree": "reboot"})  # fmt: skip
    assert cli.main(_argv(e2)) == 2
    assert e2.rig.calls == [] and _out(capsys)["row"]["status"] == "needs_human"


def test_reboot_cmd_self_guard(mk, capsys):
    """ruling P: the appliance's own host is needs_you before anything else touches it (no
    apt plan, no change; exit 2)."""
    from autohotfix.engine._run_apt import AptFns
    from tests.engine.test_run_reboot import _mid

    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    planned = []
    e.extra = {"apt": AptFns(plan=lambda runner, host, **kw: planned.append(host.id))}
    e.rig.fns = lambda **k: Rig.fns(e.rig, mine=_mid("web1"))
    assert cli.main(_argv(e)) == 2
    out = _out(capsys)
    assert e.rig.calls == [] and out["row"]["status"] == "needs_you"
    assert planned == []  # before the apt plan: its index refresh is a write on the target


def test_reboot_cmd_failure_after_write_is_exit_1(mk, capsys):
    """decision 0021: a reboot that failed after it started is exit 1."""
    e = mk(_cfgdoc([_hostdoc("web1", 101)]), Rig({"web1": _res("failed", True)}))
    assert cli.main(_argv(e)) == 1
    assert _out(capsys)["outcome"] == "failed"


def test_reboot_cmd_nothing_to_do_is_refused(mk, capsys):
    """decision 0049 rule 1: a host with no reboot reason is refused (exit 2)."""
    from autohotfix.reboot.facts import BootFacts

    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    calm = BootFacts("6.1.0-1-amd64", "boot-1", False, "6.1.0-1-amd64")
    e.rig.fns = lambda **k: Rig.fns(e.rig, facts=calm)
    assert cli.main(_argv(e)) == 2
    assert e.rig.calls == [] and "nothing asks for a reboot" in _out(capsys)["row"]["why"]


@pytest.mark.parametrize("how", ["held", "in_flight"])
def test_reboot_cmd_refuses_while_a_group_member_is_busy(mk, capsys, how):
    """ruling V (decisions 0026, 0031): under the target's lock, another member of its reboot
    group with an open hold, or with a change in flight (a `change_started` no result
    follows, e.g. the phase rebooting it now), refuses the turn: exit 2, nothing sent."""
    e = mk(_cfgdoc([_hostdoc("web1", 101, "g"), _hostdoc("web2", 102, "g")]))
    if how == "held":
        e.append(HOLD, "web2", {"host": "web2", "tag": "t1", "reason": "verify first"})
    else:
        e.append("change_started", "web2", {"host": "web2", "tag": "reboot-x-1",
                                            "tree": "reboot", "lane": "reboot"})  # fmt: skip
    assert cli.main(_argv(e)) == 2
    out = _out(capsys)
    assert e.rig.calls == [] and [r.host_id for r in e.rows("change_started")] == (
        ["web2"] if how == "in_flight" else [])  # fmt: skip
    assert out["row"]["status"] == "queued" and "group g busy: web2" in out["row"]["why"]


def test_reboot_cmd_other_groups_and_finished_members_do_not_block(mk, capsys):
    """ruling V: a hold in ANOTHER group, or a member whose change finished, does not."""
    e = mk(_cfgdoc([_hostdoc("web1", 101, "g"), _hostdoc("web2", 102, "g"),
                    _hostdoc("web3", 103, "h")]))  # fmt: skip
    e.append(HOLD, "web3", {"host": "web3", "tag": "t1", "reason": "verify first"})
    e.append("change_started", "web2", {"host": "web2", "tag": "reboot-x-1", "tree": "reboot"})
    e.append("change_reboot", "web2", {"outcome": "passed", "all_checks_ran": True,
                                       "mode": "apply", "tag": "reboot-x-1", "tree": "reboot"})  # fmt: skip
    assert cli.main(_argv(e)) == 0
    assert [c[0] for c in e.rig.calls] == ["web1"]


def test_reboot_cmd_rechecks_the_group_after_its_own_start(mk, capsys, monkeypatch):
    """decision 0031 claim-then-check, the CLI caller: a member that starts between the busy
    check and this command's own start refuses it before anything is sent (exit 2)."""
    from autohotfix.engine import _run_reboot_turn as turn

    spy = _SpyRig()
    e = mk(_cfgdoc([_hostdoc("web1", 101, "g"), _hostdoc("web2", 102, "g")]), spy)
    real = turn.record_start

    def start(store, hid, tag, tree, lane, waivers):
        e.append("change_started", "web2", {"host": "web2", "tag": "reboot-peer-1",
                                            "tree": "reboot", "lane": "reboot"})  # fmt: skip
        return real(store, hid, tag, tree, lane, waivers)

    monkeypatch.setattr(turn, "record_start", start)
    assert cli.main(_argv(e)) == 2
    assert _out(capsys)["row"]["status"] == "did_not_run"
    assert len(spy.refusals) == 1 and spy.refusals[0].startswith("group g busy: web2")


def test_reboot_cmd_missing_host_key_is_did_not_run(mk, capsys):
    """decisions 0021, 0053 r5: no `K/host-<id>.key`: exit 2, the host is never contacted."""
    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    (e.keys / "host-web1.key").unlink()
    assert cli.main(_argv(e)) == 2
    assert e.rig.calls == [] and e.rows("change_started") == []
    out = _out(capsys)
    assert out["row"]["why"] == f"no key for host web1 in {e.keys}"
    assert out["row"]["status"] == "did_not_run"


# ---- decision 0081 r4 (review r1 #2): the reboot path honours package holds


class _PkgRig(Rig):
    """Rig that records the apt packages each reboot change would install."""

    def __init__(self):
        super().__init__()
        self.packages: list[tuple[str, ...]] = []

    def change(self, runner, cfg, host, need, tag, on_write_start, fns, sleep, clock):
        self.packages.append(tuple(a.up.qualified for a in need.packages))
        return super().change(runner, cfg, host, need, tag, on_write_start, fns, sleep, clock)


def _kernel_apt():
    from autohotfix.apt.parse import AptUpgrade
    from autohotfix.apt.preview import AptPlan, AptRow
    from autohotfix.engine._run_apt import AptFns
    from autohotfix.lanes.result import Step
    from tests.engine.test_run import _debian13, _install_mode, _no_sources

    up = AptUpgrade("linux-image-amd64", "6.1.1", "6.1.2", "amd64", "Debian:12/stable-security")
    row = AptRow(up, "reboot_work", "kernel/bootloader/microcode: reboot work, not automatic")

    def plan(runner, host, fetch_copies=True):
        return AptPlan((row,), Step("apt-get update", True, ""), False)

    return AptFns(plan=plan, mode=_install_mode, os=_debian13, sources=_no_sources)


def _pkg_hold_kernel(e):
    from datetime import timedelta

    until = (NOW + timedelta(days=1)).isoformat()
    e.append("pkg_hold_set", "web1", {"tree": "apt", "package": "linux-image-amd64", "by": "op",
                                      "reason": "breaks the nic", "until": until})  # fmt: skip


def test_reboot_cmd_never_installs_a_held_kernel_package(mk, capsys):
    """review r1 #2: `autohotfix reboot` reads the package holds like `run`: a held
    reboot_work package is not handed to the reboot change (without the hold it is)."""
    e = mk(_cfgdoc([_hostdoc("web1", 101)]), _PkgRig())
    e.extra = {"apt": _kernel_apt()}
    _pkg_hold_kernel(e)
    cli.main(_argv(e))
    capsys.readouterr()
    assert e.rig.packages == [()]
    e2 = mk(_cfgdoc([_hostdoc("web1", 101)]), _PkgRig())
    e2.extra = {"apt": _kernel_apt()}
    assert cli.main(_argv(e2)) == 0
    assert e2.rig.packages == [("linux-image-amd64",)]


def test_reboot_cmd_unreadable_package_holds_refuses(mk, capsys):
    """review r1 #2, decision 0021: package holds that cannot be read refuse the reboot
    (exit 2) before any host is contacted."""
    e = mk(_cfgdoc([_hostdoc("web1", 101)]))
    e.append("pkg_hold_set", "web1", {"tree": "apt", "package": "x", "by": "op", "reason": "r",
                                      "until": "not a time"})  # fmt: skip
    assert cli.main(_argv(e)) == 2
    assert e.rig.calls == [] and "cannot read package holds" in capsys.readouterr().err
