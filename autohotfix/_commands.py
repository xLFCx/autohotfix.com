# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The closing commands alert bodies and the board name, built in ONE place (decisions 0061,
0068 r2). Paths a caller cannot know stay placeholders (`<state>`, `<config-dir>`)."""

from __future__ import annotations

WHO = "--by <who> --reason <why>"
EXPLAIN = "autohotfix explain --config-dir <config-dir> --state <state>"


def needs_human_ack(host: str, tag: str) -> str:
    return f"autohotfix needs-human ack --state <state> --host {host} --tag {tag} {WHO}"


def hold_release(host: str) -> str:
    return f"autohotfix hold release --state <state> --host {host} {WHO}"


def kill_clear() -> str:
    return f"autohotfix kill clear --state <state> {WHO}"


def breaker_resume() -> str:
    return f"autohotfix breaker resume --state <state> --config-dir <config-dir> {WHO}"
