# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix notify send | test | status` (decision 0063 r4-r8)."""

from __future__ import annotations

import json

import pytest

from autohotfix import cli
from autohotfix.notify import deliver, transports
from autohotfix.state import store as store_mod
from tests.notify._alert_fx import T0
from tests.notify._run_fx import NOW, FakeTransport, make_pair, rows, set_kill


@pytest.fixture
def pair(tmp_path, monkeypatch):
    monkeypatch.setattr(store_mod, "_now", lambda: T0.isoformat(timespec="microseconds"))
    state, cfg = make_pair(tmp_path / "a")
    set_kill(state)
    monkeypatch.setattr(cli, "_now", lambda: NOW)
    return state, cfg


@pytest.fixture
def fake(monkeypatch):
    f = FakeTransport()
    monkeypatch.setattr(transports, "send", f)
    return f


def _cmd(pair, capsys, action, *extra):
    state, cfg = pair
    code = cli.main(["notify", action, "--state", str(state), "--config-dir", str(cfg), *extra])
    out, err = capsys.readouterr()
    return code, out, err


def test_stdout_one_json_object(pair, fake, capsys):
    """decision 0063 r5: exit 0 and one JSON object {outcome, reason, sent, failed, deferred}."""
    code, out, _ = _cmd(pair, capsys, "send")
    assert code == 0 and out.count("\n") == 1 and out.endswith("\n")
    doc = json.loads(out)
    assert sorted(doc) == ["deferred", "failed", "outcome", "reason", "sent"]
    assert doc["outcome"] == "passed" and len(doc["sent"]) == 2
    assert out == json.dumps(doc, sort_keys=True) + "\n"


def test_exit_1_when_any_send_failed(pair, fake, capsys):
    """decision 0063 r5: exit 1 when any send failed; the failure is retried next pass."""
    fake.fail = {"ops-ntfy"}
    code, out, _ = _cmd(pair, capsys, "send")
    assert code == 1 and json.loads(out)["outcome"] == "failed"
    fake.fail = set()
    code, out, _ = _cmd(pair, capsys, "send")
    assert code == 0 and [s["channel"] for s in json.loads(out)["sent"]] == ["ops-ntfy"]


def test_did_not_run_exits_2_with_json(pair, fake, capsys):
    """decision 0063 r5 / 0059: a swapped pair is exit 2, the JSON says did_not_run."""
    state, _ = pair
    _, other = make_pair(state.parent.parent / "b")
    code = cli.main(["notify", "send", "--state", str(state), "--config-dir", str(other)])
    out, err = capsys.readouterr()
    assert code == 2 and json.loads(out)["outcome"] == "did_not_run"
    assert "paired with another" in err and fake.calls == []


def test_transport_looked_up_at_call_time(pair, capsys, monkeypatch):
    """decision 0063: `transports.send` patched after import is what runs (no def-time bind)."""
    from autohotfix.notify import run as nr  # imported BEFORE the patch

    f = FakeTransport()
    monkeypatch.setattr(transports, "send", f)
    code, _, _ = _cmd(pair, capsys, "send")
    assert code == 0 and len(f.calls) == 2
    g = FakeTransport()
    monkeypatch.setattr(transports, "send", g)
    s2, c2 = make_pair(pair[0].parent.parent / "c")
    set_kill(s2)
    assert nr.send_once(nr.NotifyCtx(c2, s2, None, lambda: NOW)).outcome == "passed"
    assert len(g.calls) == 2


def test_test_command_records_notify_test(pair, fake, capsys):
    """decision 0063 r7: `notify test` sends one message, appends notify_test, exits 0/1/2."""
    state, _ = pair
    code, out, _ = _cmd(pair, capsys, "test", "--channel", "ops-hook")
    assert code == 0 and json.loads(out) == {"accepted": True, "channel": "ops-hook", "why": ""}
    assert [(c[0], c[1], c[2]) for c in fake.calls] == [("ops-hook", "test", "test")]
    fake.fail = {"ops-hook"}
    code, out, _ = _cmd(pair, capsys, "test", "--channel", "ops-hook")
    assert code == 1 and json.loads(out)["why"] == "http 500"
    assert [r.payload for r in rows(state, "notify_test")] == [
        {"channel": "ops-hook", "accepted": True, "why": ""},
        {"channel": "ops-hook", "accepted": False, "why": "http 500"},
    ]
    code, _, err = _cmd(pair, capsys, "test", "--channel", "nope")
    assert code == 2 and "no channel named 'nope'" in err
    assert len(rows(state, "notify_test")) == 2
    assert rows(state, deliver.SENT, deliver.FAILED) == []  # a test never moves the window


def test_status_read_only(pair, fake, capsys):
    """decision 0063 r8: status prints open alerts and last sends; DB size and mtime unchanged."""
    state, _ = pair
    assert _cmd(pair, capsys, "send")[0] == 0
    before = (state.stat().st_size, state.stat().st_mtime_ns)
    code, out, _ = _cmd(pair, capsys, "status")
    assert code == 0 and out.count("\n") == 1
    doc = json.loads(out)
    assert [a["key"] for a in doc["open"]] == ["kill_switch"]
    assert sorted(doc["channels"]) == ["ops-hook", "ops-ntfy"]
    assert doc["channels"]["ops-ntfy"][0]["event"] == "alert"
    assert (state.stat().st_size, state.stat().st_mtime_ns) == before
    assert len(fake.calls) == 2
    assert _cmd(pair, capsys, "test", "--channel", "ops-ntfy")[0] == 0  # positive control
    assert (state.stat().st_size, state.stat().st_mtime_ns) != before
