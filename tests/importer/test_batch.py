# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The shared import core (decision 0073 r8-r10): structured outcomes, extra, stop, expiry."""

from __future__ import annotations

import threading

import pytest

from autohotfix import _cli_import, approve
from autohotfix.config.load import load_config
from autohotfix.config.write import config_dir_versions
from autohotfix.importer import ImportRefused, Password, facts, write
from autohotfix.importer.batch import BatchArgs, HostOutcome, run_batch
from autohotfix.state.store import Store
from tests.importer.test_install import USER
from tests.test_cli_import import HOSTS, SECRET, Session, _hk, world  # noqa: F401

A, B = "192.0.2.5", "192.0.2.6"
BASE_KEYS = {"host", "addr", "user", "uid", "os", "key_sha256", "from_addr", "appliance_addr"}  # I1


class ListSink:
    def __init__(self):
        self.calls: list[tuple] = []

    def refused(self, addr: str, r: ImportRefused) -> None:
        self.calls.append(("refused", addr, r.step, r.why))

    def imported(self, doc: dict, where: str) -> None:
        self.calls.append(("imported", doc["id"], where))

    def note(self, line: str) -> None:
        self.calls.append(("note", line))


def _pairs(*addrs):
    return [(a, _hk(a).partition("=")[2]) for a in addrs]


def _args(w, extra=None):
    return BatchArgs(w.cfg, w.keys, w.kh, "UTC", USER, "alice", extra)


def _run(w, *addrs, make_session=None, extra=None, **kw):
    for a in addrs:
        (w.tmp / f"t-{a}").mkdir(exist_ok=True)
    w.keys.mkdir(mode=0o700, parents=True, exist_ok=True)
    sink, store = ListSink(), Store(w.state)
    try:
        ms = make_session or _cli_import._make_session
        cred = Password(bytearray(SECRET.encode()))
        out = run_batch(_args(w, extra), w.lr, store, cred, _pairs(*addrs), ms, sink, **kw)
        return out, sink, store.ledger(), store.open_proposals()
    finally:
        store.close()


def _seed_config(w):
    s = Store(w.state)
    host = {"id": "web1", "addr": "192.0.2.50", "ssh_user": "root", "os": "debian-12",
            "windows": {"tz": "UTC"}}  # fmt: skip
    approve.bootstrap(w.cfg, {"schema": 1, "hosts": [host]}, "op", s)
    s.close()


def _versions(cfg):
    return config_dir_versions(cfg) if cfg.is_dir() else []


def test_batch_outcomes_in_order_config_mode(world):  # noqa: F811
    """decision 0073 r8: one outcome per pair, in order; with a config, one proposal each."""
    _seed_config(world)
    out, sink, _rows, props = _run(world, A, B)
    ids = {p.value["addr"]: p.host_id for p in props}
    assert out == [HostOutcome(A, "imported", host_id=ids[A]),
                   HostOutcome(B, "imported", host_id=ids[B])]  # fmt: skip
    assert len(props) == 2
    assert [c[0] for c in sink.calls] == ["imported", "imported"]
    assert sink.calls[0][2].startswith("proposal ")


def test_batch_extra_lands_in_rows_and_evidence(world):  # noqa: F811
    """decision 0073 r9: board extra in host_imported and proposal evidence; None = today."""
    _seed_config(world)
    extra = {"by": "alex", "reason": "onboard", "via": "board"}
    out, _sink, rows, props = _run(world, A, extra=extra)
    assert out[0].kind == "imported"
    (row,) = [r for r in rows if r.kind == "host_imported"]
    assert {k: row.payload[k] for k in extra} == extra
    (p,) = props
    assert {k: p.evidence[k] for k in extra} == extra
    out, _sink, rows, props = _run(world, B)
    row = [r for r in rows if r.kind == "host_imported"][-1]
    assert row.payload["addr"] == B and set(row.payload) == BASE_KEYS
    p = next(p for p in props if p.value["addr"] == B)
    assert "via" not in p.evidence and "reason" not in p.evidence


def test_batch_extra_lands_in_failed_row(world):  # noqa: F811
    """decision 0073 r9: host_import_failed carries the extra too."""
    extra = {"by": "alex", "reason": "onboard", "via": "board"}
    world.lr.verify_uid = "1000\n"
    out, _sink, rows, _p = _run(world, A, extra=extra)
    assert out[0].kind == "failed"
    (row,) = [r for r in rows if r.kind == "host_import_failed"]
    assert {k: row.payload[k] for k in extra} == extra and row.payload["step"] == "verify"


def test_batch_stop_before_second_host_no_config(world):  # noqa: F811
    """decision 0073 r10: stop mid-batch with no config: the verified host gets the removal
    steps and a host_import_failed row, the next is not started, no v1 is written."""
    stop = threading.Event()

    class StopsOnExit(Session):
        def __exit__(self, *exc):
            stop.set()

    def ms(lr, addr, user, cred, kh):
        return StopsOnExit(world.tmp / f"t-{addr}", addr)

    out, sink, rows, _p = _run(world, A, B, make_session=ms, stop=stop)
    assert [(o.addr, o.kind) for o in out] == [(A, "failed"), (B, "not_started")]
    assert out[0].host_id and "To remove it" in out[0].why and out[0].step == "write"
    assert out[1] == HostOutcome(B, "not_started")
    assert _versions(world.cfg) == []
    (row,) = [r for r in rows if r.kind == "host_import_failed"]
    assert row.payload["addr"] == A and "is still installed" in row.payload["why"]
    assert [c[0] for c in sink.calls] == ["refused"]


def test_batch_expired_marks_rest_not_started_and_writes_v1(world):  # noqa: F811
    """decision 0073 r7: past the deadline later hosts are not started; the verified ones
    are still written as v1."""
    checks, calls = [], []
    real = _cli_import._make_session

    def expired():
        checks.append(1)
        return len(checks) >= 2

    def ms(lr, addr, user, cred, kh):
        calls.append(addr)
        return real(lr, addr, user, cred, kh)

    out, sink, _rows, _p = _run(world, A, B, make_session=ms, expired=expired)
    assert [(o.addr, o.kind) for o in out] == [(A, "imported"), (B, "not_started")]
    assert calls == [A]
    (h,) = load_config(world.cfg / "v1.json").hosts
    assert h.addr == A and out[0].host_id == h.id
    assert sink.calls == [("imported", h.id, "v1")]


def test_batch_v1_race_second_writer_gets_removal_steps(world):  # noqa: F811
    """decision 0073 r8: another writer makes v1 (holding this address) after the key went
    in: this batch's write refuses, the host is failed with removal steps, one v1 exists."""

    class OtherWriterOnExit(Session):
        def __exit__(self, *exc):
            s = Store(world.state)
            try:
                other = write.host_doc("h_0000beef", A, USER, facts.read(self), "UTC")
                write.commit(s, world.cfg, [other], "bob")
            finally:
                s.close()

    def ms(lr, addr, user, cred, kh):
        return OtherWriterOnExit(world.tmp / f"t-{addr}", addr)

    out, _sink, rows, _p = _run(world, A, make_session=ms)
    (o,) = out
    assert o.kind == "failed" and "To remove it" in o.why and o.host_id != "h_0000beef"
    (row,) = [r for r in rows if r.kind == "host_import_failed"]
    assert row.payload["addr"] == A and row.payload["step"] == "write"
    assert "already imported as h_0000beef" in row.payload["why"]
    assert _versions(world.cfg) == [1]
    assert [h.id for h in load_config(world.cfg / "v1.json").hosts] == ["h_0000beef"]


class _StopsOnExit(Session):
    stop: threading.Event

    def __exit__(self, *exc):
        self.stop.set()


def _stopping(w, stop):
    def ms(lr, addr, user, cred, kh):
        sess = _StopsOnExit(w.tmp / f"t-{addr}", addr)
        sess.stop = stop
        return sess

    return ms


def test_batch_stop_during_only_host_writes_no_v1(world):  # noqa: F811
    """decision 0073 r10: a stop during the last host still writes no v1; the host gets the
    removal steps and its host_import_failed row."""
    stop = threading.Event()
    out, _sink, rows, _p = _run(world, A, make_session=_stopping(world, stop), stop=stop)
    (o,) = out
    assert o.kind == "failed" and "To remove it" in o.why and o.host_id
    assert _versions(world.cfg) == []
    (row,) = [r for r in rows if r.kind == "host_import_failed"]
    assert row.payload["addr"] == A and "is still installed" in row.payload["why"]


def test_batch_stop_in_config_mode_keeps_the_written_proposal(world):  # noqa: F811
    """decision 0073 r10: with a config, host 1's proposal is written at once; a stop then
    leaves host 2 not started and adds no failed row."""
    _seed_config(world)
    stop = threading.Event()
    out, _sink, rows, props = _run(world, A, B, make_session=_stopping(world, stop), stop=stop)
    (p,) = props
    assert out == [HostOutcome(A, "imported", host_id=p.host_id), HostOutcome(B, "not_started")]
    assert [r for r in rows if r.kind == "host_import_failed"] == []


@pytest.mark.parametrize(
    ("extra", "named"),
    [({"addr": "x"}, "'addr'"), ({"keys_dir": "x"}, "'keys_dir'"), ({"by": 1}, "'by'")],
)
def test_batch_args_extra_only_by_reason_via(tmp_path, extra, named):
    """decision 0073 r9: extra cannot override a base key; the error names the key, not the
    value."""
    with pytest.raises(ValueError, match=named) as e:
        BatchArgs(tmp_path, tmp_path, tmp_path, "UTC", USER, "alice", extra)
    assert "'x'" not in str(e.value)
    BatchArgs(
        tmp_path, tmp_path, tmp_path, "UTC", USER, "a", {"by": "a", "reason": "r", "via": "board"}
    )
