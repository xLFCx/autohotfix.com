# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/forget_host_key` (launch review r6, decision 0069 as amended 2026-12-05): forget a
changed SSH host key, dispatched by `_act` beside the control actions.

The appliance has no shell, so this is the only way to drop a host key the appliance pinned
(a rebuilt host). `_act` has already checked the Origin, session and CSRF, the `addr` field
(an IP literal in canonical form), who and why, the config and the writable state, and holds
the store under its lock. Here: the board's known_hosts (`ImportCfg.known_hosts`; no serve
flags: refused, nothing written), then `known_hosts.forget` (every line for that address
alone, all key types), then one `host_key_forgotten` row {addr, removed, by, reason, via}. No
line for the address: refused, nothing written. The next re-key or import of that address shows
the new fingerprint for the person to confirm and pins it.
"""

from __future__ import annotations

import ipaddress

from autohotfix import actions
from autohotfix.config.addr import canonical
from autohotfix.importer import ImportRefused, known_hosts

NAMES = ("forget_host_key",)
KIND = "host_key_forgotten"
NO_KNOWN_HOSTS = "this board has no known_hosts file (it runs without --known-hosts)"


def addr_ok(v: str) -> bool:
    """An IP literal written in its canonical form (so the ledger and the file agree)."""
    try:
        ipaddress.ip_address(v)
    except ValueError:
        return False
    return canonical(v) == v


def call(name: str, f: dict[str, str], store, ctx, who) -> actions.Result:
    """Code 0 with the message in `out`; code 2 a refusal that wrote nothing."""
    addr = f["addr"]
    if ctx.importer is None:
        return actions.Result(2, NO_KNOWN_HOSTS)
    try:
        n = known_hosts.forget(ctx.importer.known_hosts, addr)
    except ImportRefused as e:
        return actions.Result(2, e.why)
    if n == 0:
        return actions.Result(2, f"known_hosts has no host key for {addr}; nothing was changed")
    row = {"addr": addr, "removed": n, "by": who.by, "reason": who.reason, "via": "board"}
    from autohotfix.board import _act  # _act imports this module

    try:
        store.ledger_append(KIND, None, row)
        tail = ""
    except Exception as e:  # noqa: BLE001 - the file changed: the outcome stands (0021)
        tail = f" (the {KIND} row was not written: {_act._why(e)})"
    return actions.Result(
        0,
        f"forgot {n} host key line(s) of {addr}; the next re-key or import pins its new key" + tail,
    )


def outcome(r: actions.Result) -> tuple[str, str]:
    if r.code == 0:
        return "done", f"done: {r.out}"
    return "refused", f"refused: {r.out}"
