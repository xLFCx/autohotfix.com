# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""HTTPS pinned to a certificate fingerprint, no CA trust, no hostname check (decision 0050).

The pin is checked after the handshake and before a single request byte is sent. There is no
fallback: a mismatch closes the socket and raises CertMismatch.
"""

import hashlib
import hmac
import http.client
import socket
import ssl
from collections.abc import Callable
from typing import Any, Protocol

from autohotfix.hypervisor.base import HvFailed


class CertMismatch(HvFailed):
    """The server certificate is not the pinned one."""

    def __init__(self, kind: str) -> None:
        super().__init__(f"{kind} certificate does not match the pinned fingerprint")


class Conn(Protocol):
    def peer_der(self) -> bytes: ...

    def request(
        self, method: str, path: str, headers: dict, body: bytes | None
    ) -> tuple[int, dict, bytes]: ...

    def close(self) -> None: ...


KINDS = frozenset({"ntfy", "proxmox", "vmware", "webhook"})  # 0050 r5 hypervisors, 0062 r6
Connect = Callable[[str, int, float], Any]


class _RealConn:
    def __init__(self, host: str, port: int, timeout_s: float) -> None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self._c = http.client.HTTPSConnection(host, port, timeout=timeout_s, context=ctx)
        self._c.connect()  # TLS handshake only; nothing HTTP is sent yet
        self._host = host

    def peer_der(self) -> bytes:
        der = self._c.sock.getpeercert(binary_form=True)  # type: ignore[union-attr]
        return der or b""

    def request(
        self, method: str, path: str, headers: dict, body: bytes | None
    ) -> tuple[int, dict, bytes]:
        self._c.request(method, path, body=body, headers=headers)
        r = self._c.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()

    def close(self) -> None:
        self._c.close()


class PinnedHttps:
    def __init__(
        self,
        host: str,
        port: int,
        fingerprint: bytes,
        timeout_s: float = 30.0,
        connect: Connect | None = None,
        *,
        kind: str,
    ) -> None:
        if kind not in KINDS:
            raise ValueError("kind must be one of 'ntfy', 'proxmox', 'vmware', 'webhook'")
        self.host, self.port, self.fingerprint = host, port, fingerprint
        self.timeout_s, self.kind = timeout_s, kind
        self._connect: Connect = connect or _RealConn

    def request(
        self, method: str, path: str, headers: dict, body: bytes | None
    ) -> tuple[int, dict, bytes]:
        try:
            conn = self._connect(self.host, self.port, self.timeout_s)
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            raise HvFailed(f"{self.kind} connection failed ({_what(e)})") from None
        failure: HvFailed | None = None
        try:
            got = hashlib.sha256(conn.peer_der()).digest()
            if not hmac.compare_digest(got, self.fingerprint):
                failure = CertMismatch(self.kind)
            else:
                return conn.request(method, path, headers, body)
        except HvFailed:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as e:
            # Built from the type name only; the original (which may hold the secret) is dropped.
            failure = HvFailed(f"{self.kind} request failed ({_what(e)})")
        finally:
            conn.close()
        # Raised outside the except block: no __context__/__cause__ carries the original.
        raise failure


def _what(e: BaseException) -> str:
    if isinstance(e, (TimeoutError, socket.timeout)):
        return "timed out"
    return type(e).__name__
