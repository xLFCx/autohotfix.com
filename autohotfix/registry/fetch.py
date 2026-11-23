# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A tiny injectable JSON fetcher: HTTPS only, size-capped, no retries."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Protocol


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


class UrllibFetcher:
    def __init__(self, user_agent: str = "autohotfix", max_bytes: int = 5_000_000) -> None:
        self.user_agent = user_agent
        self.max_bytes = max_bytes

    def get_json(self, url: str, timeout: float) -> object:
        if not isinstance(url, str) or not url.startswith("https://"):
            raise FetchError(str(url), "refusing non-https URL")
        req = urllib.request.Request(
            url, headers={"User-Agent": self.user_agent, "Accept": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(self.max_bytes + 1)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise NotFound(url) from e
            raise FetchError(url, f"HTTP {e.code}") from e
        except (urllib.error.URLError, OSError) as e:  # incl. timeouts and TLS errors
            raise FetchError(url, f"{type(e).__name__}: {e}") from e
        if len(data) > self.max_bytes:
            raise FetchError(url, "response too large")
        try:
            return json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            raise FetchError(url, f"not JSON: {type(e).__name__}") from e
