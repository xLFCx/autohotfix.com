# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""One registry document is downloaded once per run (decision 0004, amended 2026-12-22).

`run` wraps its fetchers in `MemoFetcher`, whose memo lives as long as the run and is never
written to disk. Only the fields the lookups read are kept: a parsed npm document can take
hundreds of MB. A failed fetch is not kept, so the next lookup asks again. `get_json` itself
never answers from the memo: only `get_kept` does, and only the registry lookups call it.
"""

from __future__ import annotations

from collections.abc import Callable

from autohotfix.registry.fetch import Fetcher


class MemoFetcher:
    def __init__(self, inner: Fetcher) -> None:
        self.inner = inner
        self.kept: dict[str, object] = {}

    def get_json(self, url: str, timeout: float) -> object:
        return self.inner.get_json(url, timeout)

    def post_json(self, url: str, body: dict, timeout: float) -> object:
        return self.inner.post_json(url, body, timeout)


def fresh(fetcher: Fetcher) -> Fetcher:
    """The same fetcher with an empty memo: a change judges what the registry says when the
    change starts, not what it said when the run was planned."""
    return MemoFetcher(fetcher.inner) if isinstance(fetcher, MemoFetcher) else fetcher


def get_kept(
    fetcher: Fetcher, url: str, timeout: float, keep: Callable[[object], object]
) -> object:
    """`keep(document)`, from the memo when there is one. One URL always has one `keep`. The
    caller must not change the result."""
    if not isinstance(fetcher, MemoFetcher):
        return keep(fetcher.get_json(url, timeout))
    if url not in fetcher.kept:
        fetcher.kept[url] = keep(fetcher.get_json(url, timeout))
    return fetcher.kept[url]


def fields(value: object, names: tuple[str, ...]) -> object:
    """Only ``names`` of an object; anything that is not an object is returned as it is, so
    the lookup that reads it still refuses it."""
    return {k: value[k] for k in names if k in value} if isinstance(value, dict) else value
