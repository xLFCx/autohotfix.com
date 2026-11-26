# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The one autohotfix snapshot-name rule, shared by every backend (decisions 0043, 0048, 0051).

ASCII digits only: `\\d` would also match Unicode digits such as Arabic-Indic ones.
"""

import re

from autohotfix.hypervisor.base import HvFailed

SNAPSHOT_NAME_RE = re.compile(r"autohotfix-[0-9]{8}-[0-9]{4}-[0-9a-f]{8}")


def valid_snapshot_name(name: object) -> str:
    if not isinstance(name, str) or not SNAPSHOT_NAME_RE.fullmatch(name):
        raise HvFailed(f"refusing snapshot name {name!r}: not an autohotfix snapshot name")
    return name
