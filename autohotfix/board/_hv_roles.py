# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The one wording of a storage's roles (decision 0074 r6, r10): `hv_add`'s message and the
Proposals page's storage summary both use it, so the two cannot drift."""

from __future__ import annotations

ORDER = ("snapshot", "qcow2 snapshot", "backup")  # the fixed order of the roles


def role_names(snapshot: object, backup: object) -> set[str]:
    """The roles of one storage row: snapshot "yes" -> snapshot, "qcow2" -> qcow2 snapshot,
    backup true -> backup."""
    roles: set[str] = set()
    if snapshot == "yes":
        roles.add("snapshot")
    elif snapshot == "qcow2":
        roles.add("qcow2 snapshot")
    if backup is True:
        roles.add("backup")
    return roles


def role_text(roles: set[str]) -> str:
    """The roles in the fixed order joined `, `, or `no role`."""
    return ", ".join(r for r in ORDER if r in roles) or "no role"
