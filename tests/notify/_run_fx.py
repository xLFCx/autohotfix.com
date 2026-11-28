# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A paired state DB and config dir with alert channels, and a fake transport (decision 0063)."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

from autohotfix.approve import bootstrap
from autohotfix.notify.transports import SendFailed
from autohotfix.state import controls as c
from autohotfix.state.store import Store
from tests.notify._alert_fx import T0

FIX = Path(__file__).resolve().parent.parent / "config" / "fixtures"
NOW = T0 + timedelta(minutes=10)
NTFY = {"name": "ops-ntfy", "kind": "ntfy", "url": "https://ntfy.example/", "topic": "alerts"}
HOOK = {"name": "ops-hook", "kind": "webhook", "url": "http://hooks.example/in"}


def doc(channels=(NTFY, HOOK)) -> dict:
    d = json.loads((FIX / "valid_min.json").read_text())
    d["global"] = {"notify": [dict(ch) for ch in channels]}
    return d


def make_pair(root: Path, channels=(NTFY, HOOK)) -> tuple[Path, Path]:
    root.mkdir(parents=True, exist_ok=True)
    state, cfg = root / "state.db", root / "cfg"
    s = Store(state)
    try:
        bootstrap(cfg, doc(channels), "op", s)
    finally:
        s.close()
    return state, cfg


def set_kill(state: Path) -> None:
    s = Store(state)
    try:
        s.ledger_append(c.KILL_SET, None, {"by": "op", "reason": "maintenance"})
    finally:
        s.close()


def rows(state: Path, *kinds: str) -> list:
    s = Store(state)
    try:
        return [r for r in s.ledger() if r.kind in kinds]
    finally:
        s.close()


class FakeTransport:
    """Records each call; channels named in `fail` raise SendFailed("http 500")."""

    def __init__(self, fail=()):
        self.fail = set(fail)
        self.calls: list[tuple[str, str, str, object, str]] = []

    def __call__(self, ch, send, secrets_dir, at):
        self.calls.append((ch.name, send.key, send.event, secrets_dir, at))
        if ch.name in self.fail:
            raise SendFailed("http 500")
