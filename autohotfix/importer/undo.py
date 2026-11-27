# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""How a person removes an imported key by hand (decision 0053 r5, r7a).

The same steps are printed when an import fails after its key was installed (a config write
that failed, a Ctrl-C) and when a person rejects the host's ``hosts[<id>]`` proposal: the
key stays on the host until someone removes it. The facts are the import's own values
(address, user, host id, the key's fingerprint, the keys dir and the known_hosts file),
recorded in the proposal's evidence; none of them is secret (decision 0044).
"""

from __future__ import annotations

from pathlib import Path

from autohotfix.state.store import Proposal

SOURCE = "import"


def steps(
    addr: str, user: str, host_id: str, sha: str | None, keys_dir, known_hosts, sure: bool = True
) -> str:
    """One line. ``sure`` False: the key may or may not have reached the host (interrupted)."""
    key = f"the key {sha}" if sha else f"the key commented autohotfix-{host_id}"
    key += " is still installed" if sure else " may be installed"
    return (f"{key} on {addr} for user {user}. To remove it: delete the authorized_keys line "
            f"commented autohotfix-{host_id}; delete {Path(keys_dir)}/host-{host_id}.key and "
            f"host-{host_id}.key.pub; remove the {addr} line from {Path(known_hosts)}")  # fmt: skip


def evidence(doc: dict, sha: str, keys_dir, known_hosts) -> dict:
    """The fields ``from_proposal`` needs, for a ``hosts[<id>]`` import proposal."""
    return {
        "addr": doc["addr"],
        "user": doc["ssh_user"],
        "key_comment": f"autohotfix-{doc['id']}",
        "key_sha256": sha,
        "keys_dir": str(keys_dir),
        "known_hosts": str(known_hosts),
    }


def from_proposal(p: Proposal) -> str | None:
    """The removal steps for a rejected ``hosts[<id>]`` import proposal, else None."""
    if p.source != SOURCE or p.host_id is None or p.path != f"hosts[{p.host_id}]":
        return None
    ev = p.evidence if isinstance(p.evidence, dict) else {}
    val = p.value if isinstance(p.value, dict) else {}
    addr, user = ev.get("addr") or val.get("addr"), ev.get("user") or val.get("ssh_user")
    keys_dir, kh = ev.get("keys_dir"), ev.get("known_hosts")
    if not all(isinstance(x, str) for x in (addr, user, keys_dir, kh)):
        return (f"the key commented autohotfix-{p.host_id} is still installed on {addr} for "
                f"user {user}; this proposal does not record the keys dir or known_hosts "
                "file the import used: remove that authorized_keys line, the key files "
                f"host-{p.host_id}.key(.pub) and the known_hosts line by hand")  # fmt: skip
    sha = ev.get("key_sha256") if isinstance(ev.get("key_sha256"), str) else None
    return steps(addr, user, p.host_id, sha, keys_dir, kh)
