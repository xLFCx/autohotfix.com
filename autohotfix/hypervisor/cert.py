# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Read a server certificate's fingerprint without sending a request (decision 0074 r2, r4).

Every failure has one fixed, address-free text and carries no original exception.
"""

import hashlib

from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.https import Connect, _RealConn

CERT_TIMEOUT_S = 10
_TEXT = "could not read a certificate from that URL"


class CertUnreadable(HvFailed):
    def __init__(self) -> None:
        super().__init__(_TEXT)


def split_url(url: str) -> tuple[str, int]:
    """Host and port of an `https://<host>[:port]` that already passed the origin check."""
    rest = url.split("://", 1)[1].split("/", 1)[0]
    if rest.startswith("["):
        host, _, tail = rest[1:].partition("]")
        port = tail[1:] if tail.startswith(":") else ""
    elif ":" in rest:
        host, _, port = rest.partition(":")
    else:
        host, port = rest, ""
    return host, int(port) if port else 443


def colon_hex(fp: bytes) -> str:
    return ":".join(f"{b:02X}" for b in fp)


def read_fingerprint(
    url: str, connect: Connect | None = None, timeout_s: float = CERT_TIMEOUT_S
) -> bytes:
    """SHA-256 of the peer DER. Never sends a request; the connection is always closed."""
    der = b""
    try:
        host, port = split_url(url)
        conn = (connect or _RealConn)(host, port, timeout_s)
        try:
            der = conn.peer_der()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - one text for every failure, nothing chained
        der = b""
    if not der:
        raise CertUnreadable from None
    return hashlib.sha256(der).digest()
