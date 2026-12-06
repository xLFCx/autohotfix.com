# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`apt_security/<host>`: one alert per host while security updates are pending (decision
0080 r5, 0061; ruling R16: it reads only `apt_outcome` rows)."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import timedelta

import pytest

from autohotfix.engine import run as engine_run
from autohotfix.engine._apt_outcome import KIND, record
from autohotfix.engine._run_apt import REFRESH
from autohotfix.engine._run_host import host_row
from autohotfix.engine.schedule import RowPlan
from autohotfix.notify import TITLE_MAX
from autohotfix.notify import _apt_source as src
from autohotfix.notify import alerts as al
from autohotfix.notify._recovery import OWNED
from tests.notify._alert_fx import CFG, T0, at

SEC, REG, UNC = "security update; ", "regular update; ", "security update (unconfirmed); "
NOW = T0 + timedelta(minutes=10)


def pkg(name, old, new, status="apt_watch", label=SEC, host="web1"):
    return RowPlan(host, "apt", name, old, new, status, label + "unattended-upgrades will install this", None)  # fmt: skip


def outcome(store, *rows, host="web1", minutes=0.0):
    """What a completed plan of the host records (the engine's own writer)."""
    return record(store, host, list(rows), T0 + timedelta(minutes=minutes))


def summary(store, rows=()):
    p = {"outcome": "passed", "reason": "r", "kill_switch": None, "breaker": None}
    rows = [asdict(r) for r in rows]
    store.ledger_append(engine_run.SUMMARY, None, p | {"rows": rows, "changes": []})


def refresh(store, host="web1"):
    store.ledger_append(REFRESH, host, {"tree": "apt", "step": {}, "at": "x", "pve_node": None})


def derived(store, now=NOW):
    return al.derive(store, CFG, now)


def alerts(store, now=NOW):
    return src.apt_security(store, CFG, now)[0]


def test_source_registered_and_owned():
    names = [n for n, _ in al.SOURCES]
    assert names.index("apt_security") == names.index("did_not_run") + 1
    assert OWNED["apt_security"] == ("apt_security/",)


def test_open_with_security_rows(store, clock):
    outcome(store, pkg("zlib1g", "1:1.2.13", "1:1.2.14"), pkg("curl", "8.1", "8.2", label=REG))
    a = derived(store).alerts["apt_security/web1"]
    assert a.title == "1 security updates pending on web1"
    assert a.priority == "high"
    assert "zlib1g 1:1.2.13 → 1:1.2.14" in a.body and "curl" not in a.body
    assert "--host web1" in a.body


def test_unconfirmed_counts(store, clock):
    outcome(store, pkg("a", "1", "2"), pkg("u", "1", "2", label=UNC))
    assert alerts(store)["apt_security/web1"].title.startswith("2 security")


def test_cadence_run_keeps_alert_open(store, clock):
    outcome(store, pkg("zlib1g", "1", "2"))
    first = alerts(store)["apt_security/web1"]
    w = RowPlan("web1", "apt", "", None, None, "wait", "apt runs every 3 h and once per x", None)
    summary(store, [w])
    summary(store, [w])
    assert alerts(store)["apt_security/web1"] == first


@pytest.mark.parametrize(
    "path",
    [
        "error_after_refresh",  # C1 (1): the pass raised after the refresh: tree "" did_not_run
        "concurrent_summary",  # C1 (2): another run's empty / lock_busy summary lands between
        "lost_summary_then_stop",  # C1 (3): A's summary lost, then kill switch / paused runs
    ],
)
def test_c1_paths_keep_the_alert_open(store, clock, path):
    """None of these writes an apt_outcome, so the previous one stands: never RECOVERED."""
    outcome(store, pkg("zlib1g", "1", "2"))
    first = alerts(store)["apt_security/web1"]
    refresh(store)
    if path == "error_after_refresh":
        summary(store, [host_row("web1", "did_not_run", "unexpected error: X")])
    elif path == "concurrent_summary":
        summary(store)
        summary(store, [host_row("web1", "lock_busy", "host lock busy")])
    else:
        summary(store, [host_row("web1", "kill_switch", "k")])
        summary(store, [host_row("web1", "paused", "p")])
        summary(store, [host_row("web1", "breaker", "b")])
    d = derived(store)
    assert d.alerts["apt_security/web1"] == first


def test_recovered_when_none_pending(store, clock):
    outcome(store, pkg("zlib1g", "1", "2"))
    assert "apt_security/web1" in alerts(store)
    outcome(store, minutes=2)  # a completed plan with nothing pending
    a, covered = src.apt_security(store, CFG, NOW)
    assert a == {} and "apt_security/web1" not in covered


def test_no_outcome_is_covered_never_recovered(store, clock):
    d = derived(store)
    assert "apt_security/web1" not in d.alerts and "apt_security/web1" in d.covered


def test_stale_outcome_is_covered(store, clock):
    """A configured host no longer planned keeps nothing open: after 7 days it is unknown."""
    outcome(store, pkg("zlib1g", "1", "2"))
    later = T0 + src.STALE + timedelta(minutes=1)
    a, covered = src.apt_security(store, CFG, later)
    assert "apt_security/web1" not in a and "apt_security/web1" in covered
    a, covered = src.apt_security(store, CFG, T0 + src.STALE)
    assert "apt_security/web1" in a and "apt_security/web1" not in covered


def test_kernel_counts_urgent(store, clock):
    outcome(store, pkg("linux-image-amd64", "6.1", "6.2", status="reboot_work"),
            pkg("zlib1g", "1", "2"))  # fmt: skip
    a = alerts(store)["apt_security/web1"]
    assert a.priority == "urgent" and a.title.startswith("2 security")


def test_multiarch_priority_package_is_urgent(store, clock):
    outcome(store, pkg("openssl:amd64", "3.0.1", "3.0.2"))
    assert alerts(store)["apt_security/web1"].priority == "urgent"


def test_regular_only_no_alert(store, clock):
    outcome(store, pkg("curl", "1", "2", label=REG), pkg("openssl", "1", "2", label=REG))
    assert alerts(store) == {}


def test_removal_rows_never_raise_it(store, clock):
    outcome(store, pkg("oldpkg", "1", None, status="needs_you"))
    assert alerts(store) == {}


def test_unconfigured_host_ignored(store, clock):
    outcome(store, pkg("zlib1g", "1", "2", host="gone"), host="gone")
    assert alerts(store) == {}
    assert "apt_security/gone" not in derived(store).covered


def test_hosts_are_separate(store, clock):
    outcome(store, pkg("zlib1g", "1", "2"))
    outcome(store, pkg("curl", "1", "2", label=REG, host="web2"), host="web2")
    a, covered = src.apt_security(store, CFG, NOW)
    assert set(a) == {"apt_security/web1"} and covered == frozenset()


def test_since_is_earliest_first_seen_and_carries_over(store, clock):
    outcome(store, pkg("zlib1g", "1", "2"), minutes=0)
    outcome(store, pkg("zlib1g", "1", "2"), pkg("bash", "4", "5"), minutes=1)
    outcome(store, pkg("zlib1g", "1", "2"), pkg("bash", "4", "5"), minutes=2)
    assert alerts(store)["apt_security/web1"].since == T0.isoformat(timespec="microseconds")
    outcome(store, pkg("zlib1g", "1", "3"), pkg("bash", "4", "5"), minutes=3)  # new version
    want = (T0 + timedelta(minutes=1)).isoformat(timespec="microseconds")
    assert alerts(store)["apt_security/web1"].since == want


def test_title_is_capped_like_build(store, clock):
    host = "h" * 300
    cfg = type(CFG)(hosts=(type(CFG.hosts[0])(id=host),))
    outcome(store, pkg("zlib1g", "1", "2", host=host), host=host)
    a = src.apt_security(store, cfg, NOW)[0][f"apt_security/{host}"]
    assert len(a.title) == TITLE_MAX and a.title.endswith("…")


@pytest.mark.parametrize(
    "payload",
    [{}, {"pending": "x"}, {"pending": [3]}, {"pending": [{"name": "a"}]}],
)
def test_bad_outcome_is_source_failed(store, clock, payload):
    store.ledger_append(KIND, "web1", payload)
    d = derived(store)
    assert "source_failed/apt_security" in d.alerts
    assert "apt_security/web1" not in d.alerts


def test_latest_apt_plan(store, clock):
    assert src.latest_apt_plan(store, "web1") is None
    outcome(store, pkg("zlib1g", "1", "2"))
    rid = outcome(store, minutes=1)
    got = src.latest_apt_plan(store, "web1")
    assert got is not None and got[0].id == rid and got[1] == []


def test_reads_no_summary(store, clock, monkeypatch):
    """Only the host's newest outcome is decoded; never a run_summary (launch review B6)."""
    at(clock, 0)
    outcome(store, pkg("zlib1g", "1", "2"))
    for _ in range(20):
        summary(store, [host_row("web1", "did_not_run", "x")])
    seen = {"summary": 0, "outcome": 0}
    real = json.loads

    def counting(x, *a, **k):
        if isinstance(x, str):
            seen["summary"] += '"rows"' in x
            seen["outcome"] += '"pending"' in x
        return real(x, *a, **k)

    monkeypatch.setattr(json, "loads", counting)
    assert "apt_security/web1" in alerts(store)
    assert seen == {"summary": 0, "outcome": 1}
    store.ledger()  # positive control: the counter sees a full read
    assert seen["summary"] == 20


# ---- apt_unoffered/<host> (decision 0064 r7 amended, 0080; rulings R1, R15, R16) ----

UNOFF = {"source": "openssl", "ids": ["DSA-9999-1"], "fixed": "3.5.1-2"}


def checked(store, *unoffered, host="web1", minutes=0.0, unfixed=None):
    """A completed plan whose apt vulnerability check completed (`HostPlan.apt_vulns`)."""
    vulns = {"unoffered": list(unoffered), "unfixed": unfixed or {}}
    return record(store, host, [], T0 + timedelta(minutes=minutes), vulns)


def unoffered(store, now=NOW):
    return src.apt_unoffered(store, CFG, now)


def test_unoffered_registered_and_owned():
    names = [n for n, _ in al.SOURCES]
    assert names.index("apt_unoffered") == names.index("apt_security") + 1
    assert OWNED["apt_unoffered"] == ("apt_unoffered/",)


def test_unoffered_alert_high(store, clock):
    """One alert per host listing the ids; priority high (no severity mapping)."""
    two = {"source": "glibc", "ids": ["DLA-9999-2", "DEBIAN-CVE-2099-0003"], "fixed": "2.41-13"}
    checked(store, UNOFF, two)
    a = derived(store).alerts["apt_unoffered/web1"]
    assert a.priority == "high"
    assert "web1" in a.title and "not offered" in a.title
    for s in ("openssl: DSA-9999-1 fixed in 3.5.1-2", "glibc: DLA-9999-2, DEBIAN-CVE-2099-0003"):
        assert s in a.body
    assert "--host web1" in a.body
    assert a.since == T0.isoformat(timespec="microseconds")


def test_unoffered_since_carries_over(store, clock):
    checked(store, UNOFF)
    checked(store, UNOFF, minutes=5)
    assert unoffered(store)[0]["apt_unoffered/web1"].since == T0.isoformat(timespec="microseconds")


def test_unoffered_empty_recovers_unfixed_never_alerts(store, clock):
    checked(store, UNOFF)
    assert "apt_unoffered/web1" in unoffered(store)[0]
    checked(store, minutes=1, unfixed={"libc6:amd64": 300})
    a, covered = unoffered(store)
    assert a == {} and "apt_unoffered/web1" not in covered


@pytest.mark.parametrize("how", ["none", "unchecked", "stale"])
def test_unoffered_unknown_is_covered(store, clock, how):
    """R15: no outcome, an outcome whose check did not run (OSV failed, CVE off, an
    unsupported OS: no `unoffered` key), or a stale one: held back, never RECOVERED."""
    now = NOW
    if how != "none":
        checked(store, UNOFF)
    if how == "unchecked":
        outcome(store, minutes=1)
    if how == "stale":
        now = T0 + src.STALE + timedelta(minutes=1)
    a, covered = unoffered(store, now)
    assert "apt_unoffered/web1" not in a and "apt_unoffered/web1" in covered


@pytest.mark.parametrize(
    "bad",
    [
        "x",
        [3],
        [{"source": "openssl", "ids": "DSA-9999-1", "fixed": "1", "first_seen": "t"}],
        [{"source": "openssl", "ids": [3], "fixed": "1", "first_seen": "t"}],
        [{"source": "openssl", "ids": ["DSA-9999-1"], "first_seen": "t"}],
    ],
)
def test_bad_unoffered_is_source_failed(store, clock, bad):
    store.ledger_append(KIND, "web1", {"pending": [], "unoffered": bad})
    d = derived(store)
    assert "source_failed/apt_unoffered" in d.alerts and "apt_unoffered/web1" not in d.alerts
