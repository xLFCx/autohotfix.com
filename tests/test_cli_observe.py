# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix observe sample | start | status` (decision 0056 r1, r2, r5, r7, r8)."""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta

import pytest

from autohotfix import _cli_observe, approve, cli
from autohotfix.observe import Sample
from autohotfix.state import observe
from autohotfix.state.store import Store
from autohotfix.target.runner import TargetUnreachable
from tests.observe.test_sample import CMD, HOST, IP, T0, URL, USER, Fake, ok, outputs

WEB2 = {**HOST, "id": "web2", "addr": "192.0.2.12"}
SENTINELS = (IP, USER, URL, CMD)


@pytest.fixture
def env(tmp_path, monkeypatch):
    state, cfg, keys = tmp_path / "state.db", tmp_path / "cfg", tmp_path / "keys"
    keys.mkdir()
    for hid in ("web1", "web2"):
        (keys / f"host-{hid}.key").write_text("k")
    s = Store(state)
    approve.bootstrap(cfg, {"schema": 1, "hosts": [HOST, WEB2]}, "op", s)
    s.close()
    fakes = {"web1": Fake(), "web2": Fake()}
    clock = {"now": T0}
    monkeypatch.setattr(_cli_observe, "_make_runner", lambda host, key, kh: fakes[host.id])
    monkeypatch.setattr(_cli_observe, "_now", lambda: clock["now"])
    base = ["--state", str(state), "--config-dir", str(cfg)]
    sample = ["observe", "sample", *base, "--keys-dir", str(keys), "--known-hosts", str(keys)]
    return {"state": state, "base": base, "sample": sample, "fakes": fakes, "clock": clock}


def _dump(state) -> str:
    c = sqlite3.connect(state)
    try:
        names = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        return json.dumps({n: [list(r) for r in c.execute(f"SELECT * FROM {n}")] for n in names})
    finally:
        c.close()


def test_sample_stores_no_ip_user_url_or_command(env, capsys):
    """decision 0056 r3: sentinels in every fake output (stdout and stderr), in a failed
    section and in an unreachable host's error never reach a table, the ledger or output."""
    bad = outputs()
    bad[("who",)] = ok(f"{USER} {IP}", rc=1)
    env["fakes"]["web2"] = Fake(bad)
    assert cli.main(env["sample"]) == 0
    env["clock"]["now"] = t1 = T0 + timedelta(minutes=5)
    env["fakes"]["web1"] = Fake(outputs("11 900 4 access.log\n", t1))
    down = outputs()
    down[("getconf", "_NPROCESSORS_ONLN")] = TargetUnreachable("web2", f"{IP} {USER} {URL} {CMD}")
    env["fakes"]["web2"] = Fake(down)
    assert cli.main(env["sample"]) == 2
    assert cli.main(["observe", "status", *env["base"]]) == 0
    assert cli.main(["observe", "status", *env["base"], "--json"]) == 0
    out = capsys.readouterr()
    s = Store(env["state"])
    try:
        payloads = json.dumps([r.payload for r in s.ledger()])
        assert observe.hours(s, "web1", T0)[0][1]["requests_total"] == 4  # positive control
        assert observe.host_state(s, "web2").last_error == "unreachable"
    finally:
        s.close()
    blob = _dump(env["state"]) + payloads + out.out + out.err
    assert "observe_failed" in blob and "web2" in out.out
    for sentinel in SENTINELS:
        assert sentinel not in blob, sentinel


def test_sample_output_and_exit_codes(env, capsys):
    """decision 0056 r7: 0 when every host was sampled or skipped, 2 when any did not run."""
    assert cli.main(env["sample"]) == 0
    assert capsys.readouterr().out == "web1 sampled\nweb2 sampled\n"
    env["clock"]["now"] = T0 + timedelta(minutes=1)
    assert cli.main(env["sample"]) == 0
    assert "web1 skipped: already sampled in this slot\n" in capsys.readouterr().out
    env["clock"]["now"] = T0 + timedelta(minutes=5)
    down = outputs()
    down[("cat", "/proc/loadavg")] = TargetUnreachable("web1", "down")
    env["fakes"]["web1"] = Fake(down)
    assert cli.main(env["sample"]) == 2
    assert capsys.readouterr().out == "web1 did_not_run: unreachable\nweb2 sampled\n"


def test_sample_refuses_an_unpaired_state(env, tmp_path, capsys):
    other = tmp_path / "other.db"
    argv = [*env["sample"]]
    argv[argv.index("--state") + 1] = str(other)
    assert cli.main(argv) == 2 and not other.exists()


def test_start_hours_bounds(env, capsys):
    """decision 0056 r1: N 1-720; 0 and 721 are refused and write nothing."""
    for bad in ("0", "721"):
        argv = ["observe", "start", *env["base"], "--host", "web1", "--hours", bad, "--by", "op"]
        assert cli.main(argv) == 2
        assert "hours must be 1-720" in capsys.readouterr().err
    s = Store(env["state"])
    try:
        assert observe.host_state(s, "web1") is None
    finally:
        s.close()
    argv = ["observe", "start", *env["base"], "--host", "web1", "--hours", "720", "--by", "op"]
    assert cli.main(argv) == 0
    s = Store(env["state"])
    try:
        st = observe.host_state(s, "web1")
        assert st.period_hours == 720 and st.period_start == T0
        assert [r.kind for r in s.ledger()][-1] == "observe_started"
    finally:
        s.close()


def test_start_unknown_host_and_default_hours(env, capsys):
    argv = ["observe", "start", *env["base"], "--host", "nope", "--by", "op"]
    assert cli.main(argv) == 2 and "unknown host: nope" in capsys.readouterr().err
    assert cli.main(["observe", "start", *env["base"], "--host", "web2", "--by", "op"]) == 0
    s = Store(env["state"])
    try:
        assert observe.host_state(s, "web2").period_hours == 48
    finally:
        s.close()


def _fill(state, n: int) -> None:
    s = Store(state)
    try:
        observe.start(s, "web1", 48, T0, "op")
        for i in range(n):
            at = T0 + timedelta(minutes=5 * i)
            smp = Sample("web1", at, 0.1, {}, 0, None, None, None, ())
            observe.record(s, smp, observe.slot_of(at), {})
        s.ledger_append(
            "observe_propose", "web1", {"outcome": "refused", "why": "period not ended"}
        )
    finally:
        s.close()


def test_status_expected_and_coverage(env, capsys):
    """A 48 h period, 6 h in, 70 samples: expected 72, coverage 97%."""
    _fill(env["state"], 70)
    env["clock"]["now"] = T0 + timedelta(hours=6)
    assert cli.main(["observe", "status", *env["base"], "--host", "web1", "--json"]) == 0
    (row,) = json.loads(capsys.readouterr().out)
    assert row == {
        "host": "web1",
        "period_start": "2026-11-27T12:01:00+00:00",
        "period_end": "2026-11-29T12:01:00+00:00",
        "got": 70,
        "expected": 72,
        "coverage": 97,
        "last_sample": "2026-11-27T17:46:00+00:00",
        "last_error": None,
        "complete": False,
        "last_propose_refusal": "period not ended",
    }
    assert cli.main(["observe", "status", *env["base"], "--host", "web1"]) == 0
    text = capsys.readouterr().out
    assert "samples 70/72 (97%)" in text and "complete: no" in text
    assert "last propose refusal: period not ended" in text


def test_status_expected_caps_at_the_period_and_unobserved_host(env, capsys):
    _fill(env["state"], 3)
    env["clock"]["now"] = T0 + timedelta(hours=60)
    assert cli.main(["observe", "status", *env["base"], "--json"]) == 0
    web1, web2 = json.loads(capsys.readouterr().out)
    assert web1["expected"] == 576 and web1["complete"] is True and web1["coverage"] == 1
    assert web2["host"] == "web2" and web2["period_start"] is None and web2["expected"] == 0
    assert web2["coverage"] is None and web2["complete"] is False
    assert cli.main(["observe", "status", *env["base"], "--host", "nope"]) == 2
