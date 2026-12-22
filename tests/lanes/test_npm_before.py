# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""0001 (amended 2026-12-22): npm resolves a `^`/`~` spec as of the target's publish time, so a
newer release in range does not take its place."""

from __future__ import annotations

import pytest

from autohotfix.registry import FetchError
from tests.lanes.test_npm_lane import (
    BEFORE,
    OWNER,
    PKG_NEW,
    PKG_OLD,
    REG,
    TMP,
    FakeFetcher,
    Script,
    do_preview,
    ok,
    registry_body,
    resolve_argv,
    step,
)


def _spec(prefix):
    """The happy preview with another spec prefix in package.json."""
    old, new = (b.replace(b'"^', b'"' + prefix) for b in (PKG_OLD, PKG_NEW))
    s = Script().preview_only().result("temp_read", ok(old))
    return s.set("temp_write", (["tee", "--", f"{TMP}/package.json"], OWNER, ok(new), new))


@pytest.mark.parametrize("prefix", [b"^", b"~"])
def test_a_range_spec_resolves_as_of_the_target(prefix):
    res, r = do_preview(_spec(prefix))  # the script pins the argv, --before included
    assert res.outcome == "passed", res.steps
    assert BEFORE[0] in step(res, "resolve").detail
    assert sum(c.argv[:2] == ["npm", "install"] for c in r.calls) == 1


def test_an_exact_spec_needs_no_date():
    s = _spec(b"").set("resolve", (resolve_argv(()), OWNER, ok()))
    assert do_preview(s)[0].outcome == "passed"


@pytest.mark.parametrize(
    "published, before",
    [
        ("2026-11-20T23:59:59.999Z", "2026-11-21T00:00:00.000Z"),
        ("2026-11-20T10:30:00.250+01:00", "2026-11-20T09:30:00.251Z"),
    ],
)
def test_the_date_is_one_millisecond_later_in_utc(published, before):
    s = Script().preview_only()
    s.set("resolve", (resolve_argv([f"--before={before}"]), OWNER, ok()))
    f = FakeFetcher({REG + "examplepkg": registry_body("1.2.3", published=published)})
    assert do_preview(s, fetcher=f)[0].outcome == "passed"


def test_a_failure_with_the_date_is_resolved_again_without_it():
    """A package the target needs can be published just after it (ETARGET with --before)."""
    s = Script().preview_only().result("resolve", ok(rc=1, stderr=b"npm error code ETARGET\n"))
    s.insert_after("resolve", "again", (resolve_argv(()), OWNER, ok()))
    res, _ = do_preview(s)
    assert res.outcome == "passed" and res.all_checks_ran is True, res.steps
    assert "npm exited 1 with --before=" in step(res, "resolve_dated").detail
    assert "--before" not in step(res, "resolve").detail


def test_a_failed_date_lookup_is_did_not_run_before_npm_runs():
    s = Script().preview_only().drop("resolve", "temp_lock_new", "ls_before")
    f = FakeFetcher({REG + "examplepkg": FetchError(REG, "HTTP 503")})
    res, _ = do_preview(s, fetcher=f)
    assert (res.outcome, res.all_checks_ran, res.decision) == ("did_not_run", False, None)
    assert "lookup failed: examplepkg@1.2.3" in step(res, "registry").detail


def test_a_target_the_registry_does_not_have_is_left_to_decide():
    """0003: refused by the decision, not resolved with an invented date."""
    s = Script().preview_only().drop("ls_before").set("resolve", (resolve_argv(()), OWNER, ok()))
    f = FakeFetcher({REG + "examplepkg": registry_body("9.9.9")})
    res, _ = do_preview(s, fetcher=f)
    assert res.decision.verdict == "refuse", res.decision
