# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A fixed 48 h observation data set for the board's observation page (decision 0071).

Quiet hours 02-06 UTC carry zero activity (score 0); every other hour has load 1.0 (score 1).
Example names only: host web1.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from autohotfix import approve
from autohotfix.config.write import load_live
from autohotfix.state import observe
from tests.observe.test_sample import HOST
from tests.observe.test_windows import doc

START = datetime(2026, 11, 20, tzinfo=UTC)
END = START + timedelta(hours=48)
QUIET = {h: 0.0 for h in range(2, 7)}
# Hour 10 is the busiest on three dimensions; hour 11 is half of it on those three and equal on
# load, so its score is 1.0 + 3 * 0.5 = 2.5 (the 0..5 scale of 0057 r2).
BUSY = {10: {"conns_sum": 120, "sessions_sum": 120, "requests_total": 120},
        11: {"conns_sum": 60, "sessions_sum": 60, "requests_total": 60}}  # fmt: skip


def seed(store, hid="web1", level=None, hours=48, start=START, samples=None, extra=None):
    """Start a 48 h period and insert `hours` hourly rows; `samples` maps UTC hour -> count;
    `extra` maps UTC hour -> doc field overrides."""
    level = QUIET if level is None else level
    observe.start(store, hid, 48, start, "op")
    with store.transaction() as c:
        for i in range(hours):
            at = (start + timedelta(hours=i)).isoformat(timespec="seconds")
            h = (start + timedelta(hours=i)).hour
            d = json.dumps(
                doc(level.get(h, 1.0), (samples or {}).get(h, 12), **(extra or {}).get(h, {}))
            )
            c.execute("INSERT INTO observe_hours (host_id, hour, doc) VALUES (?, ?, ?)",
                      (hid, at, d))  # fmt: skip


def world(store, cfg_dir, tz="UTC"):
    """Bootstrap a config with web1 in `tz`; return (cfg_dir, its Host)."""
    host = HOST | {"windows": {"tz": tz}}
    approve.bootstrap(cfg_dir, {"schema": 1, "hosts": [host]}, "op", store)
    _, cfg = load_live(cfg_dir)
    return cfg.hosts[0]
