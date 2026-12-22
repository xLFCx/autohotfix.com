# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The last look before a risky change starts (decisions 0029, 0033, 0034, 0048).

A safety net can take an hour. The window, the kill switch, the breaker, the pause and the
hold were read before it, so they are read again once it is taken and before `change_started`.
"""

from __future__ import annotations

from autohotfix.apt.apply import WriteRefused
from autohotfix.config.model import Config, Host
from autohotfix.config.window import in_window
from autohotfix.engine._run_change import RunState, check_stops, host_stop
from autohotfix.state.store import Store


def recheck(ctx, store: Store, cfg: Config, host: Host, st: RunState, window: str | None) -> None:
    """Raises WriteRefused (nothing was sent; prune removes the net) when the change may no
    longer start. ``window``: "deploy" or "reboot"; None when a person chose to run outside
    it. A stop also stops the rest of the run, as everywhere (`check_stops`)."""
    now = ctx.now()
    check_stops(store, cfg, now, st, f"after the safety net of {host.id}")
    stop = st.stop or host_stop(store, cfg, host.id, now, st) or st.stop
    if stop is not None:
        raise WriteRefused(stop[1])
    if window is not None and not in_window(host.windows, window, now):
        raise WriteRefused(
            f"the {window} window closed while the safety net was taken (decision 0029)"
        )
