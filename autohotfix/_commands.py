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


def kill_set() -> str:
    return f"autohotfix kill set --state <state> {WHO}"


def kill_clear() -> str:
    return f"autohotfix kill clear --state <state> {WHO}"


def breaker_resume() -> str:
    return f"autohotfix breaker resume --state <state> --config-dir <config-dir> {WHO}"


def pause_set(host: str) -> str:
    return (
        f"autohotfix pause set --state <state> --config-dir <config-dir> --host {host} "
        f"--for <length> {WHO}"
    )


def pause_release(host: str) -> str:
    return f"autohotfix pause release --state <state> --config-dir <config-dir> --host {host} {WHO}"


def pkg_hold_set(host: str, tree: str, pkg: str) -> str:
    return (
        f"autohotfix pkg-hold set --state <state> --config-dir <config-dir> --host {host} "
        f"--tree {tree} --package {pkg} --for <length> {WHO}"
    )


def bad_release_release(kind: str, pkg: str, version: str) -> str:
    return (
        f"autohotfix bad-release release --state <state> --kind {kind} --package {pkg} "
        f"--version {version} {WHO}"
    )


def pkg_hold_release(host: str, tree: str, pkg: str) -> str:
    return (
        f"autohotfix pkg-hold release --state <state> --config-dir <config-dir> --host {host} "
        f"--tree {tree} --package {pkg} {WHO}"
    )
