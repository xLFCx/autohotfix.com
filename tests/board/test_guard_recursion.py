# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A stored value nested too deep to decode is "cannot tell", never a 500 (decision 0068 r6)."""

from __future__ import annotations

import sqlite3

import pytest

from autohotfix.board import _guard
from autohotfix.board.app import CannotTell
from tests.board._pages_env import app_client, make

DEEP = "[" * 200_000 + "]" * 200_000


def test_read_maps_recursion_error_to_cannot_tell():
    def boom():
        raise RecursionError("maximum recursion depth exceeded")

    with pytest.raises(CannotTell) as e:
        _guard.read(boom)
    assert str(e.value) == "RecursionError: a stored row has an unexpected shape"


def _insert(env, sql, args):
    c = sqlite3.connect(env.state)
    try:
        c.execute(sql, args)
        c.commit()
    finally:
        c.close()


# Measured. Since launch review B6 a page decodes only the kinds it reads: /runs reads only
# run_summary rows and /setup only discover/import rows, so a deep row of the other kind is not
# theirs to refuse; every page that reads the deep row is cannot tell. Since 2026-12-22 (decision
# 0040) the holds, needs-human and applied readers name their kinds too, so / and /hosts read
# change rows and no discover_run row.
@pytest.mark.parametrize(
    "kind, expected",
    [
        ("discover_run", {"/": 200, "/runs": 200, "/setup": 503, "/hosts": 200}),
        ("change_pip", {"/": 503, "/hosts": 503}),
        ("run_summary", {"/": 503, "/runs": 503, "/setup": 200, "/hosts": 503}),
    ],
)
def test_deep_ledger_payload_is_503_on_every_page(tmp_path, kind, expected):
    env = make(tmp_path)
    _insert(
        env,
        "INSERT INTO ledger (at, kind, host_id, payload) VALUES (?, ?, ?, ?)",
        ("2026-11-28T11:00:00.000000+00:00", kind, None, DEEP),
    )
    c = app_client(env, tmp_path)
    got = {p: c.call("GET", p) for p in expected}
    assert {p: r["status"] for p, r in got.items()} == expected
    for p, status in expected.items():
        assert ("cannot tell" in got[p]["body"]) == (status == 503), p
        assert "Traceback" not in got[p]["body"], p


def test_deep_proposal_payload_is_503(tmp_path):
    env = make(tmp_path)
    _insert(
        env,
        "INSERT INTO proposals (created_at, source, host_id, path, value, evidence, status)"
        " VALUES (?, ?, ?, ?, ?, ?, 'open')",
        ("2026-11-28T11:00:00.000000+00:00", "test", "web1", "hosts.web1.x", DEEP, "{}"),
    )
    r = app_client(env, tmp_path).call("GET", "/proposals")
    assert r["status"] == 503 and "cannot tell" in r["body"]


def test_deep_observe_hour_doc_is_503(tmp_path):
    from tests.views._observe_data import seed

    env = make(tmp_path)
    st = env.store()
    try:
        seed(st, "web1", hours=3)  # an active watch period with stored hours
    finally:
        st.close()
    _insert(env, "UPDATE observe_hours SET doc = ? WHERE host_id = 'web1'", (DEEP,))
    r = app_client(env, tmp_path).call("GET", "/observation")
    assert r["status"] == 503 and "cannot tell" in r["body"]
    assert "Traceback" not in r["body"]
