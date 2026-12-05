# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What a person may add as a `person` proposal (decision 0060).

`check` refuses, in this order: a path outside ALLOWED (r2), a value with a secret-named key at
any depth (r3, decision 0044: the refusal names the key, never the value), a path that cannot
be applied, and a value with which the config would not load through the full validated
loader (r1, decision 0042). Nothing is written: the document is copied and checked in memory.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from autohotfix._ids import HOST_ID_RE
from autohotfix.config import _path
from autohotfix.config._validate import _UNIT_RE
from autohotfix.config.load import ConfigError, validate_doc

# the config's id shape (hosts and hypervisor connections alike), without its anchors
_ID = HOST_ID_RE.pattern.removeprefix(r"\A").removesuffix(r"\Z")
_HOST_KEYS = ("approved", "low_risk_during_watch", "hypervisor", "windows", "reboot",
              "reboot_group")  # fmt: skip
# the config's unit-name shape, without its anchors; a unit name never starts with '-'
_UNIT = "(?!-)" + _UNIT_RE.pattern.removeprefix("^").removesuffix("$")
_UNIT_KEYS = ("precheck", "pickup", "health")  # 0060 r2 as amended in the plan 9 final review
_APT_KEYS = ("enabled", "exclude", "origins_off")  # 0060 r2 as amended in plan 10
ALLOWED: tuple[re.Pattern, ...] = (
    re.compile(rf"\Ahosts\[{_ID}\]\.(?:{'|'.join(_HOST_KEYS)})\Z"),
    re.compile(rf"\Ahosts\[{_ID}\]\.units\[{_UNIT}\]\.(?:{'|'.join(_UNIT_KEYS)})\Z"),
    re.compile(rf"\Ahosts\[{_ID}\]\.apt\.(?:{'|'.join(_APT_KEYS)})\Z"),
    re.compile(rf"\Ahypervisors\[{_ID}\]\Z"),
    re.compile(r"\Aglobal\.notify\Z"),  # 0060 r2 as amended 2026-12-05 (launch review B8)
)
SECRET_KEYS = frozenset({"token", "secret", "password", "private_key"})
_LIMIT = ("hosts[<id>].{" + ",".join(_HOST_KEYS) + "}, hosts[<id>].units[<name>].{"
          + ",".join(_UNIT_KEYS) + "}, hosts[<id>].apt.{" + ",".join(_APT_KEYS)
          + "}, hypervisors[<id>] or global.notify")  # fmt: skip


def allowed(path: str) -> bool:
    return any(p.fullmatch(path) for p in ALLOWED)


def host_id(path: str) -> str | None:
    """The host a path belongs to (the store's host_id): `hosts[<id>]...` -> <id>, else None
    (`hypervisors[<id>]`, `global.notify`)."""
    name, key = _path.parse(path)[0]
    return key if name == "hosts" else None


def secret_key(value: Any) -> str | None:
    """The first key (any depth, case-insensitive) named like a secret, or None."""
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in SECRET_KEYS:
                return k
            if (hit := secret_key(v)) is not None:
                return hit
    elif isinstance(value, list):
        for v in value:
            if (hit := secret_key(v)) is not None:
                return hit
    return None


def refusal(path: str, value: Any) -> str:
    """'' when a stored `person` proposal still meets r2 (path) and r3 (secret keys), else the
    one-line rule it breaks (decision 0060 r6: `approve` re-checks before writing)."""
    try:
        if not allowed(path):
            return f"{path!r} is not a path a person adds (allowed: {_LIMIT})"
        if (key := secret_key(value)) is not None:
            return f"the value has a key named {key!r}: secrets are never put in a proposal"
    except RecursionError:
        return "the value nests too deep"
    return ""


def check(cfg_doc: dict, path: str, value: Any) -> str:
    """'' when `value` at `path` may be proposed by a person, else the refusal (one line)."""
    try:
        return _check(cfg_doc, path, value)
    except RecursionError:
        return "the value nests too deep"


def _check(cfg_doc: dict, path: str, value: Any) -> str:
    if not allowed(path):
        return f"{path!r} is not a path a person adds (allowed: {_LIMIT})"
    if (key := secret_key(value)) is not None:
        return (f"the value has a key named {key!r}: secrets are never put in a proposal; put "
                "them in a file under --secrets-dir")  # fmt: skip
    doc = copy.deepcopy(cfg_doc)
    try:
        _path.apply(doc, path, copy.deepcopy(value))
    except _path.PathError as e:
        return f"cannot apply {path}: {e}"
    try:
        validate_doc(doc, "<config with the proposal applied>")
    except ConfigError as e:
        return f"the config would not load: {e.json_path}: {e.problem}"
    return ""
