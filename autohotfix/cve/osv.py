# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""OSV client (decision 0064 rules 2, 3, 5, 6): which installed versions have advisories.

Only `{ecosystem, name, version}` (and a `page_token`) ever leaves; no host, path or
tree string is passed in. An answer that cannot be read is `OsvFailed`, never an empty
result (decision 0021): the caller turns it into did-not-run. Nothing unvalidated
reaches a URL (decision 0043 style): an id must match `ID_RE` first.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from autohotfix.cve import Vuln
from autohotfix.registry.fetch import Fetcher, FetchError

BATCH = 1000
PAGES = 10  # per package, the querybatch answer counting as page 1
TIMEOUT = 30.0
MAX_BYTES = 5_000_000  # the cap the production fetcher is built with
ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


class OsvFailed(Exception):
    """OSV could not be read; `why` names the failure, never a response body."""

    def __init__(self, why: str) -> None:
        super().__init__(why)
        self.why = why


def _id(x: object, what: str) -> str:
    if not isinstance(x, str) or not ID_RE.fullmatch(x):
        raise OsvFailed(f"OSV {what} has an invalid id")
    return x


def _token(d: dict) -> str | None:
    t = d.get("next_page_token")
    if t is None or t == "":
        return None
    if not isinstance(t, str):
        raise OsvFailed("OSV next_page_token is not a string")
    return t


def _stub_ids(d: dict, what: str) -> list[str]:
    vulns = d.get("vulns", [])
    if not isinstance(vulns, list):
        raise OsvFailed(f"OSV {what} vulns is not a list")
    out = []
    for v in vulns:
        if not isinstance(v, dict):
            raise OsvFailed(f"OSV {what} vuln is not an object")
        out.append(_id(v.get("id"), what))
    return out


class Osv:
    """One instance per pass: the detail memo lives and dies with it."""

    def __init__(self, fetcher: Fetcher, base: str) -> None:
        self._f = fetcher
        self._base = base
        self._memo: dict[str, Vuln | None] = {}
        self._failed: OsvFailed | None = None  # the pass's first failure, re-raised after

    def lookup(
        self, ecosystem: str, pkgs: Sequence[tuple[str, str]]
    ) -> dict[tuple[str, str], tuple[Vuln, ...]]:
        if self._failed is not None:
            raise OsvFailed(self._failed.why)
        try:
            return self._lookup(ecosystem, pkgs)
        except OsvFailed as e:
            self._failed = e
            raise

    def _lookup(
        self, ecosystem: str, pkgs: Sequence[tuple[str, str]]
    ) -> dict[tuple[str, str], tuple[Vuln, ...]]:
        keys = list(dict.fromkeys(pkgs))
        out: dict[tuple[str, str], tuple[Vuln, ...]] = {}
        for i in range(0, len(keys), BATCH):
            chunk = keys[i : i + BATCH]
            for key, ids in zip(chunk, self._batch(ecosystem, chunk), strict=True):
                found = (self._detail(v) for v in ids)
                out[key] = tuple(v for v in found if v is not None)
        return out

    def _post(self, path: str, body: dict) -> dict:
        try:
            r = self._f.post_json(self._base + path, body, TIMEOUT)
        except FetchError as e:
            raise OsvFailed(f"OSV {path}: {e.reason}") from e
        if not isinstance(r, dict):
            raise OsvFailed(f"OSV {path} answer is not an object")
        return r

    def _batch(self, ecosystem: str, chunk: list[tuple[str, str]]) -> list[list[str]]:
        queries = [{"package": {"ecosystem": ecosystem, "name": n}, "version": v} for n, v in chunk]
        results = self._post("/v1/querybatch", {"queries": queries}).get("results")
        if not isinstance(results, list) or len(results) != len(chunk):
            raise OsvFailed("OSV querybatch results is missing, not a list or the wrong length")
        out = []
        for (name, version), res in zip(chunk, results, strict=True):
            if not isinstance(res, dict):
                raise OsvFailed("OSV querybatch result is not an object")
            ids = _stub_ids(res, "querybatch")
            token = _token(res)
            pages = 1
            while token is not None:
                if pages == PAGES:
                    raise OsvFailed(f"OSV answer has more than {PAGES} pages")
                pages += 1
                body = {
                    "package": {"ecosystem": ecosystem, "name": name},
                    "version": version,
                    "page_token": token,
                }
                page = self._post("/v1/query", body)
                ids += _stub_ids(page, "query")
                token = _token(page)
            out.append(list(dict.fromkeys(ids)))
        return out

    def _detail(self, vid: str) -> Vuln | None:
        if vid in self._memo:
            return self._memo[vid]
        url = self._base + "/v1/vulns/" + _id(vid, "detail request")
        try:
            doc = self._f.get_json(url, TIMEOUT)
        except FetchError as e:
            raise OsvFailed(f"OSV vulns detail: {e.reason}") from e
        if not isinstance(doc, dict):
            raise OsvFailed("OSV detail is not an object")
        if doc.get("id") != vid:
            raise OsvFailed("OSV detail id differs from the one asked for")
        aliases = doc.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
            raise OsvFailed("OSV detail aliases is not a list of strings")
        alias = next((a for a in aliases if a.startswith("CVE-")), None)
        if alias is not None:
            _id(alias, "detail alias")
        withdrawn = doc.get("withdrawn")
        if withdrawn is not None and not (isinstance(withdrawn, str) and withdrawn):
            raise OsvFailed("OSV detail withdrawn is not a timestamp string")
        vuln = None if withdrawn else Vuln(vid, alias, doc)
        self._memo[vid] = vuln
        return vuln
