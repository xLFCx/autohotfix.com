# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A tiny injectable JSON fetcher: HTTPS only, size-capped, no retries.

A GET accepts gzip (npm documents shrink about ten times). The cap holds for the bytes received
and for the decompressed document, and decompression stops at the cap."""

from __future__ import annotations

import gzip
import http.client
import io
import json
import urllib.error
import urllib.request
import zlib
from typing import Protocol
from urllib.parse import urlsplit


class FetchError(Exception):
    def __init__(self, url: str, reason: str) -> None:
        super().__init__(f"{url}: {reason}")
        self.url = url
        self.reason = reason


class NotFound(FetchError):
    """HTTP 404."""

    def __init__(self, url: str) -> None:
        super().__init__(url, "not found (HTTP 404)")


class Fetcher(Protocol):
    def get_json(self, url: str, timeout: float) -> object: ...

    def post_json(self, url: str, body: dict, timeout: float) -> object: ...


def _is_https_same_host(url: str, host: str | None) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.hostname is not None and parts.hostname == host


class _SameHostHttpsRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https on the host the request started at."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not _is_https_same_host(newurl, urlsplit(req.full_url).hostname):
            raise FetchError(req.full_url, "refusing redirect to a different host or non-https URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A POST follows no redirect: urllib would replay a 30x POST as a GET (decision 0004)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise FetchError(req.full_url, "refusing redirect on POST")


class UrllibFetcher:
    def __init__(self, user_agent: str = "autohotfix", max_bytes: int = 5_000_000) -> None:
        self.user_agent = user_agent
        self.max_bytes = max_bytes

    def get_json(self, url: str, timeout: float) -> object:
        if not isinstance(url, str) or not url.startswith("https://"):
            raise FetchError(str(url), "refusing non-https URL")
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": self.user_agent,
                "Accept": "application/json",
                "Accept-Encoding": "gzip",
            },
        )
        return self._send(req, url, _SameHostHttpsRedirect(), timeout)

    def post_json(self, url: str, body: dict, timeout: float) -> object:
        """POST `body` as JSON; the GET rules apply and any redirect is refused."""
        if not isinstance(url, str) or not url.startswith("https://"):
            raise FetchError(str(url), "refusing non-https URL")
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers={
                "User-Agent": self.user_agent,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        return self._send(req, url, _NoRedirect(), timeout)

    def _send(
        self,
        req: urllib.request.Request,
        url: str,
        redirects: urllib.request.HTTPRedirectHandler,
        timeout: float,
    ) -> object:
        try:
            opener = urllib.request.build_opener(redirects)
            with opener.open(req, timeout=timeout) as resp:
                final = resp.geturl()
                data = resp.read(self.max_bytes + 1)
                coding = (resp.headers.get("Content-Encoding") or "identity").strip().lower()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise NotFound(url) from e
            raise FetchError(url, f"HTTP {e.code}") from e
        except FetchError:
            raise
        except (
            urllib.error.URLError,
            OSError,
            http.client.HTTPException,
        ) as e:  # incl. timeouts, TLS
            raise FetchError(url, f"{type(e).__name__}: {e}") from e
        if not _is_https_same_host(final, urlsplit(url).hostname):
            raise FetchError(url, "response came from a different host or non-https URL")
        if len(data) > self.max_bytes:
            raise FetchError(url, "response too large")
        if coding in ("gzip", "x-gzip"):
            data = self._gunzip(url, data)
        elif coding != "identity":
            raise FetchError(url, f"unexpected content encoding {coding[:40]!r}")
        try:
            return json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError) as e:
            raise FetchError(url, f"not JSON: {type(e).__name__}") from e

    def _gunzip(self, url: str, data: bytes) -> bytes:
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
                out = f.read(self.max_bytes + 1)
        except (OSError, EOFError, zlib.error) as e:  # damaged or cut short
            raise FetchError(url, f"bad gzip body: {type(e).__name__}") from e
        if len(out) > self.max_bytes:
            raise FetchError(url, "response too large")
        return out
