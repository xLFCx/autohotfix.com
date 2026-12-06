# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One `notify send` pass: lock, state pairing, config, record after acceptance (decision 0063)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from autohotfix.notify import alerts as al
from autohotfix.notify import deliver
from autohotfix.notify import run as nr
from autohotfix.state.lock import NOTIFY_LOCK, named_lock
from autohotfix.state.store import Store
from tests.notify._run_fx import NOW, NTFY, FakeTransport, make_pair, rows, set_kill
from tests.notify.servers import Smtp


def _ctx(state, cfg, transport=None, now=NOW, secrets_dir=None):
    return nr.NotifyCtx(cfg, state, secrets_dir, lambda: now, transport)


@pytest.fixture
def pair(tmp_path, clock):
    state, cfg = make_pair(tmp_path / "a")
    set_kill(state)
    return state, cfg


def test_send_once_sends_and_records(pair):
    """decision 0063 r1-r2: each due send goes out and an accepted one is recorded."""
    state, cfg = pair
    fake = FakeTransport()
    rep = nr.send_once(_ctx(state, cfg, fake))
    assert rep.outcome == "passed" and rep.failed == () and rep.deferred == ()
    assert sorted((s["channel"], s["key"], s["event"]) for s in rep.sent) == [
        ("ops-hook", "kill_switch", "alert"),
        ("ops-ntfy", "kill_switch", "alert"),
    ]
    assert {(c[0], c[1], c[4]) for c in fake.calls} == {
        ("ops-ntfy", "kill_switch", "2026-11-24T00:10:00+00:00"),
        ("ops-hook", "kill_switch", "2026-11-24T00:10:00+00:00"),
    }
    sent = rows(state, deliver.SENT)
    assert sorted(r.payload["channel"] for r in sent) == ["ops-hook", "ops-ntfy"]
    again = nr.send_once(_ctx(state, cfg, fake, now=NOW + timedelta(hours=1)))
    assert again.outcome == "passed" and again.sent == () and again.reason == "nothing due"
    assert len(fake.calls) == 2


def test_lock_busy_did_not_run(pair):
    """decision 0063 r4 / 0032: a busy notify lock is did_not_run; nothing is sent."""
    state, cfg = pair
    fake = FakeTransport()
    with named_lock(state, NOTIFY_LOCK, timeout_s=0):
        rep = nr.send_once(_ctx(state, cfg, fake))
    assert rep.outcome == "did_not_run" and "lock" in rep.reason
    assert fake.calls == [] and rows(state, deliver.SENT, deliver.FAILED) == []
    assert nr.send_once(_ctx(state, cfg, fake)).outcome == "passed"  # released again


def test_notify_lock_is_not_a_host_lock(tmp_path):
    """decision 0063 r4: `_notify` can never be a host id, and a bad lock name is refused."""
    state = tmp_path / "state.db"
    with named_lock(state, NOTIFY_LOCK, timeout_s=0), named_lock(state, "notify", timeout_s=0):
        pass
    assert (tmp_path / "state.db.locks" / "_notify.lock").is_file()
    for bad in ("", "__notify", "../x", "a/b", "_"):
        with pytest.raises(ValueError), named_lock(state, bad, timeout_s=0):
            pass


def test_swapped_pair_did_not_run_no_row(tmp_path, clock):
    """decision 0059 / 0063 r5: a swapped --state/--config-dir is did_not_run, no row, no lock."""
    s1, _ = make_pair(tmp_path / "a")
    _, c2 = make_pair(tmp_path / "b")
    set_kill(s1)
    fake = FakeTransport()
    rep = nr.send_once(_ctx(s1, c2, fake))
    assert rep.outcome == "did_not_run" and "paired with another" in rep.reason
    assert fake.calls == [] and rows(s1, deliver.SENT, deliver.FAILED) == []
    assert not (tmp_path / "a" / "state.db.locks").exists()


def test_bad_config_did_not_run(pair):
    """decision 0021 / 0063 r5: a config that does not load is did_not_run, never "nothing due"."""
    state, cfg = pair
    (cfg / "v1.json").write_text("{")
    fake = FakeTransport()
    rep = nr.send_once(_ctx(state, cfg, fake))
    assert rep.outcome == "did_not_run" and rep.reason.startswith("config:")
    assert fake.calls == [] and rows(state, deliver.SENT, deliver.FAILED) == []


def test_naive_now_did_not_run(pair):
    """decision 0021: a pass that cannot derive its alerts is did_not_run."""
    state, cfg = pair
    rep = nr.send_once(_ctx(state, cfg, FakeTransport(), now=NOW.replace(tzinfo=None)))
    assert rep.outcome == "did_not_run"


def test_no_channels_passed_with_reason(tmp_path, clock):
    """decision 0063 r6: no channels configured is passed, with a reason that says so."""
    state, cfg = make_pair(tmp_path / "a", channels=())
    set_kill(state)
    rep = nr.send_once(_ctx(state, cfg, FakeTransport()))
    assert (rep.outcome, rep.reason) == ("passed", "no channels configured: nothing alerts")


def test_failed_send_is_recorded_and_failed(pair):
    """decision 0063 r2: a refused send appends notify_failed with its why; outcome failed."""
    state, cfg = pair
    rep = nr.send_once(_ctx(state, cfg, FakeTransport(fail={"ops-hook"})))
    assert rep.outcome == "failed"
    assert [(f["channel"], f["why"]) for f in rep.failed] == [("ops-hook", "http 500")]
    assert [s["channel"] for s in rep.sent] == ["ops-ntfy"]
    (row,) = rows(state, deliver.FAILED)
    assert row.payload == {"key": "kill_switch", "channel": "ops-hook", "event": "alert",
                           "why": "http 500"}  # fmt: skip


def test_unexpected_transport_error_keeps_only_the_type(pair):
    """decision 0044 / 0063 r2: an unexpected exception is recorded by type, never its text."""
    state, cfg = pair

    def boom(ch, send, secrets_dir, at):
        raise RuntimeError("Bearer s3cr3t-token")

    rep = nr.send_once(_ctx(state, cfg, boom))
    assert rep.outcome == "failed"
    assert {f["why"] for f in rep.failed} == {"transport error (RuntimeError)"}
    assert "s3cr3t" not in repr(rows(state, deliver.FAILED))


def test_cap_defers_the_rest(pair, monkeypatch):
    """decision 0063 r3: sends past the cap are listed as deferred, never dropped or failed."""
    state, cfg = pair
    monkeypatch.setattr(deliver, "CAP", 0)
    fake = FakeTransport()
    rep = nr.send_once(_ctx(state, cfg, fake))
    assert rep.outcome == "passed" and rep.sent == () and fake.calls == []
    assert sorted(d["channel"] for d in rep.deferred) == ["ops-hook", "ops-ntfy"]


def test_missing_secrets_dir_fails_that_send(tmp_path, clock):
    """decision 0063 / 0062 r5: a channel needing a secret with no --secrets-dir fails that
    send with a why naming it, not a crash; the real transport is used and sends nothing."""
    state, cfg = make_pair(tmp_path / "a", channels=(NTFY | {"auth": True},))
    set_kill(state)
    rep = nr.send_once(_ctx(state, cfg, None))
    assert rep.outcome == "failed"
    (f,) = rep.failed
    assert f["channel"] == "ops-ntfy" and "secrets directory" in f["why"]


def test_status_is_read_only(pair):
    """decision 0063 r8: status lists the open alerts and the last sends and writes nothing."""
    state, cfg = pair
    nr.send_once(_ctx(state, cfg, FakeTransport()))
    before = (state.stat().st_size, state.stat().st_mtime_ns)
    code, out = nr.status(_ctx(state, cfg))
    assert code == 0
    assert [(a["key"], a["since"]) for a in out["open"]] == [
        ("kill_switch", "2026-11-24T00:00:00.000000+00:00")
    ]
    assert out["channels"]["ops-hook"][0]["key"] == "kill_switch"
    assert (state.stat().st_size, state.stat().st_mtime_ns) == before
    assert rows(state, "notify_test", deliver.FAILED) == []


def test_send_once_passes_covered_to_due(pair, monkeypatch):
    """decision 0063 / 0061: `send_once` hands `derive`'s covered keys to `due`, so a hold
    folded into a needs-human alert is not sent RECOVERED by a real pass."""
    state, cfg = pair
    nr.send_once(_ctx(state, cfg, FakeTransport()))  # kill_switch alerted on both channels
    real = al.derive

    def kill_covered(store, c, now):
        d = real(store, c, now)
        return al.Derived(
            {k: a for k, a in d.alerts.items() if k != "kill_switch"}, d.covered | {"kill_switch"}
        )

    monkeypatch.setattr(al, "derive", kill_covered)
    rep = nr.send_once(_ctx(state, cfg, FakeTransport(), now=NOW + timedelta(hours=1)))
    assert rep.outcome == "passed" and rep.sent == ()


def test_malformed_notify_sent_is_did_not_run(pair):
    """decision 0063 / 0021: a notify_sent row that cannot be read makes the pass did_not_run
    naming the row, and nothing is sent."""
    state, cfg = pair
    s = Store(state)
    try:
        rid = s.ledger_append(deliver.SENT, None, {"channel": 3})
    finally:
        s.close()
    fake = FakeTransport()
    rep = nr.send_once(_ctx(state, cfg, fake))
    assert rep.outcome == "did_not_run" and f"unreadable notify_sent row {rid}" in rep.reason
    assert fake.calls == []


def _downgrade(state, to="0006"):
    import sqlite3

    con = sqlite3.connect(state)
    con.execute("DELETE FROM schema_migrations WHERE version > ?", (to,))
    con.commit()
    con.close()


def test_status_newer_db_says_upgrade(pair):
    """plan 12 M3: a DB newer than the package says upgrade, never "run any writing command"."""
    import sqlite3

    state, cfg = pair
    con = sqlite3.connect(state)
    con.execute("INSERT INTO schema_migrations (version, applied_at) VALUES ('9999', 'x')")
    con.commit()
    con.close()
    code, out = nr.status(_ctx(state, cfg))
    assert code == 2 and "newer than this version" in out and "upgrade autohotfix" in out
    assert "run any writing command" not in out


def test_status_does_not_migrate_older_db(pair):
    """decision 0063 r8: status on a DB behind the package refuses and writes nothing."""
    import sqlite3

    state, cfg = pair
    _downgrade(state)
    before = (state.stat().st_size, state.stat().st_mtime_ns)
    code, out = nr.status(_ctx(state, cfg))
    assert code == 2 and out == (
        "state DB is at migration 0006, this version needs 0010: run any writing command first"
    )
    assert (state.stat().st_size, state.stat().st_mtime_ns) == before
    con = sqlite3.connect(f"file:{state}?mode=ro", uri=True)
    assert con.execute("SELECT max(version) FROM schema_migrations").fetchone()[0] == "0006"
    con.close()


def _mail(port: int) -> dict:
    return {"name": "ops-mail", "kind": "email", "smtp_host": "127.0.0.1", "port": port,
            "tls": "none", "from": "ahf@mail.example",
            "to": ["ops@mail.example", "typo@mail.example"]}  # fmt: skip


def test_r7_a_partly_refused_email_is_recorded_as_sent_to_who_got_it(tmp_path, clock):
    """launch review r7 (decisions 0061, 0063 r2): one refused recipient must not re-send the
    open alert to the others every pass. The partial delivery is a `notify_sent` row that names
    who got it and who refused, so the 23 h window moves; the pass says so (failed, exit 1) once,
    and the next passes are quiet until the repeat is due."""
    smtp = Smtp(refuse=frozenset({"typo@mail.example"})).start()
    try:
        state, cfg = make_pair(tmp_path / "a", channels=(_mail(smtp.port),))
        set_kill(state)
        reps = [nr.send_once(_ctx(state, cfg, now=NOW + timedelta(minutes=m)))
                for m in (0, 15, 30, 45)]  # fmt: skip
        assert [m[1] for m in smtp.messages] == [["ops@mail.example"]]
        assert reps[0].outcome == "failed" and reps[0].sent == ()
        (f,) = reps[0].failed
        assert f["key"] == "kill_switch" and f["refused"] == ["typo@mail.example"]
        assert f["why"].startswith("recipients refused: 1")
        assert [(r.outcome, r.reason) for r in reps[1:]] == [("passed", "nothing due")] * 3
        (row,) = rows(state, deliver.SENT)
        assert row.payload["delivered_to"] == ["ops@mail.example"]
        assert row.payload["refused"] == ["typo@mail.example"]
        assert rows(state, deliver.FAILED) == []
        # the repeat at 23 h goes to every recipient again (0061 / 0063 r1)
        late = nr.send_once(_ctx(state, cfg, now=NOW + timedelta(hours=23)))
        kill = [m for m in smtp.messages if b"key: kill_switch" in m[2]]
        assert late.outcome == "failed" and len(kill) == 2
    finally:
        smtp.close()


def test_r7_a_partial_delivery_shows_who_refused_in_status(tmp_path, clock):
    """launch review r7 / 0063 r8: `notify status` names the refused recipients of the last
    send, so the bad address is visible after the pass that met it."""
    smtp = Smtp(refuse=frozenset({"typo@mail.example"})).start()
    try:
        state, cfg = make_pair(tmp_path / "a", channels=(_mail(smtp.port),))
        set_kill(state)
        nr.send_once(_ctx(state, cfg))
    finally:
        smtp.close()
    code, out = nr.status(_ctx(state, cfg))
    assert code == 0
    (entry,) = out["channels"]["ops-mail"]
    assert entry["refused"] == ["typo@mail.example"]
