# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Hosts pages (decision 0068 r3, r7): ids not addresses, one host's rows, 404."""

from __future__ import annotations

import pytest

from autohotfix.board import page_hosts
from autohotfix.state.controls import PAUSE
from autohotfix.state.holds import HOLD
from tests.board._pages_env import app_client, make, render
from tests.test_cli_explain import _row, _summary


def test_hosts_lists_ids_not_addresses(tmp_path):
    """decision 0068 r3, r7: one row per host with state, pause, hold, windows, counts and
    did_not_run whys; no address."""
    env = make(tmp_path)
    env.append(PAUSE, "web1", {"until": "2026-11-29T00:00:00+00:00", "by": "op", "reason": "x"})
    env.append(HOLD, "web2", {"reason": "hold-why"})
    _summary(env, [_row("web1", "examplelib", "wait", "w"),
                   _row("web1", "examplecore", "did_not_run", "no ssh")])  # fmt: skip
    status, body = render(env, page_hosts.render_list)
    assert status == 200 and "192.0.2" not in body
    for s in ("web1", "web2", "approved", "2026-11-29T00:00:00+00:00", "hold-why", "UTC",
              "10:00-14:00", "wait 1", "did_not_run 1", "no ssh"):  # fmt: skip
        assert s in body


def test_host_page_unknown_id_404(tmp_path):
    """decision 0068 r3: an id not in the config is a 404, not an empty list."""
    env = make(tmp_path)
    status, body = render(env, page_hosts.render_one, {"id": "nope"})
    assert status == 404 and "<table" not in body


def test_host_page_rows_only_that_host(tmp_path):
    """decision 0068 r3: /hosts/<id> lists that host's rows only."""
    env = make(tmp_path)
    _summary(
        env, [_row("web1", "examplelib", "wait", "w1"), _row("web2", "examplecore", "queued", "w2")]
    )
    status, body = render(env, page_hosts.render_one, {"id": "web2"})
    assert status == 200 and "examplecore" in body and "examplelib" not in body
    assert "192.0.2" not in body


@pytest.mark.parametrize(
    "row, outcome",
    [(_row("web1", "examplelib", "made_up_status", "w"), "passed"),
     (_row("web1", "examplelib", "wait", "w"), 5)],
)  # fmt: skip
def test_hosts_list_cannot_tell_on_bad_summary(tmp_path, row, outcome):
    """decisions 0068 r6, 0021: an unknown status or a non-str run outcome is a 503 on /hosts
    and /hosts/<id>, the same as on /, never a page that counts it."""
    env = make(tmp_path)
    _summary(env, [row], outcome=outcome)
    c = app_client(env, tmp_path)
    for path in ("/", "/hosts", "/hosts/web1"):
        r = c.call("GET", path)
        assert r["status"] == 503 and "cannot tell" in r["body"], path
