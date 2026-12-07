# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Bad releases in the ledger (decision 0082): exact version, every host, fail closed."""

from __future__ import annotations

import pytest

from autohotfix import actions
from autohotfix.engine.decide import Change
from autohotfix.state import bad_releases as br
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.store import Store

WHO = actions.Who("admin", "upstream fixed it in 1.46.1")


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "s.db")
    yield s
    s.close()


OTEL = Change("OpenTelemetry_API", "1.45.0", "1.46.0")


def _record(store, change=OTEL, kind="pip", cause="rolled_back", host="web1", tree="/srv/app"):
    return br.record(store, host, tree, kind, change, "run-1", cause)


def test_record_and_read_back(store):
    """decision 0082: one `bad_release_set` row for the one change, the package normalized
    (PEP 503), host and tree of the rollback kept; `open_bad_releases` reads it back."""
    assert _record(store) == "opentelemetry-api==1.46.0"
    (r,) = store.ledger(kinds={br.SET})
    assert r.host_id == "web1"
    assert r.payload | {} == {
        "kind": "pip", "package": "opentelemetry-api", "version": "1.46.0", "old": "1.45.0",
        "tree": "/srv/app", "tag": "run-1", "cause": "rolled_back", "by": "autohotfix",
        "reason": "opentelemetry-api 1.46.0 rolled back by change run-1",
    }  # fmt: skip
    (b,) = br.open_bad_releases(store).values()
    assert (b.kind, b.package, b.version, b.host, b.tree, b.cause) == (
        "pip", "opentelemetry-api", "1.46.0", "web1", "/srv/app", "rolled_back")  # fmt: skip
    assert br.why(b).startswith("bad release: opentelemetry-api 1.46.0 was rolled back on web1 ")
    assert br.why(b).endswith(" UTC")


def test_record_writes_one_change_a_package_it_added_too(store):
    """decision 0082: the state layer writes exactly the one change it is handed (the
    one-package rule is the engine's); a package the change added is a release it installed."""
    assert _record(store, Change("beta", None, "2.0")) == "beta==2.0"
    assert set(br.open_bad_releases(store)) == {("pip", "beta", "2.0")}
    with pytest.raises(ValueError):
        _record(store, Change("gamma", "3.0", "3.0.0"))  # not a change: nothing installed
    assert len(store.ledger(kinds={br.SET})) == 1


def test_failed_rollback_cause_has_its_own_why(store):
    _record(store, cause="rollback_failed")
    (b,) = br.open_bad_releases(store).values()
    assert "its rollback was not proven" in br.why(b)


def test_exact_version_only_and_newer_is_not_held(store):
    """decision 0082: only X==V; V+1, V-1 or another ecosystem's same name is not held. The
    version compares in the ecosystem's scheme (1.46 == 1.46.0 for pip)."""
    _record(store)
    bad = br.open_bad_releases(store)
    assert br.held(bad, "pip", "opentelemetry.api", "1.46.0") is not None
    assert br.held(bad, "pip", "OpenTelemetry-API", "1.46") is not None
    assert br.held(bad, "pip", "opentelemetry-api", "1.46.1") is None
    assert br.held(bad, "pip", "opentelemetry-api", "1.45.0") is None
    assert br.held(bad, "npm", "opentelemetry-api", "1.46.0") is None
    assert br.held(bad, "pip", "opentelemetry-api", None) is None


def test_apt_name_arch_matches_both_ways(store):
    _record(store, Change("libexample1:amd64", "1.0-1", "1.0-2"), kind="apt", tree="apt")
    bad = br.open_bad_releases(store)
    assert br.held(bad, "apt", "libexample1", "1.0-2") is not None
    assert br.held(bad, "apt", "libexample1:amd64", "1.0-2") is not None
    assert br.held(bad, "apt", "libexample1", "1.0-3") is None


def test_pulled_in_uses_the_package_hold_words(store):
    """decision 0082 reuses 0081 r4's "would pull in held package" for a change set."""
    _record(store)
    bad = br.open_bad_releases(store)
    why = br.pulled_in(bad, "pip", [Change("web-framework", "2.0", "2.1"),
                                    Change("opentelemetry-api", "1.45.0", "1.46.0")])  # fmt: skip
    assert why.startswith("would pull in held package opentelemetry-api (bad release: ")
    assert br.pulled_in(bad, "pip", [("opentelemetry-api", "1.46.1")]) is None


def test_admin_release_lifts_it_and_is_logged(store):
    """decision 0082: `bad_release_release` (by, reason, host_id None) lifts it; a second
    release refuses and writes nothing."""
    _record(store)
    r = actions.bad_release_release(store, "pip", "OpenTelemetry_API", "1.46", WHO, None)
    assert r.code == 0 and r.out["released"] == "opentelemetry-api==1.46.0"
    assert br.open_bad_releases(store) == {}
    (rel,) = store.ledger(kinds={br.RELEASE})
    assert rel.host_id is None
    assert rel.payload == {"kind": "pip", "package": "opentelemetry-api", "version": "1.46.0",
                           "by": "admin", "reason": "upstream fixed it in 1.46.1"}  # fmt: skip
    again = actions.bad_release_release(store, "pip", "opentelemetry-api", "1.46.0", WHO, None)
    assert again.code == 2 and len(store.ledger(kinds={br.RELEASE})) == 1
    _record(store)  # a new rollback of the same version holds it again
    assert len(br.open_bad_releases(store)) == 1


@pytest.mark.parametrize(
    ("kind", "package", "version"),
    [("deb", "foo", "1.0"), ("pip", "foo*", "1.0"), ("pip", "foo", "1.0 2"), ("pip", "foo", "")],
)
def test_release_refuses_a_bad_shape(store, kind, package, version):
    _record(store)
    assert actions.bad_release_release(store, kind, package, version, WHO, None).code == 2
    assert store.ledger(kinds={br.RELEASE}) == []


GOOD = {"kind": "pip", "package": "foo", "version": "1.0", "old": "0.9", "tree": "/srv/app",
        "tag": "t1", "cause": "rolled_back", "by": "autohotfix", "reason": "r"}  # fmt: skip


@pytest.mark.parametrize(
    ("kind", "host", "change"),
    [
        (br.SET, "web1", {"kind": "deb"}),
        (br.SET, "web1", {"package": ""}),
        (br.SET, "web1", {"version": None}),
        (br.SET, "web1", {"cause": "maybe"}),
        (br.SET, "web1", {"tree": 3}),
        (br.SET, "web1", {"old": ""}),
        (br.SET, "web1", {"by": " "}),
        (br.SET, None, {}),
        (br.RELEASE, "web1", {}),
        (br.RELEASE, None, {"reason": None}),
    ],
)
def test_malformed_row_fails_closed(store, kind, host, change):
    """decision 0082 (as 0021): a row of the wrong shape is "cannot tell", never "none"."""
    store.ledger_append(kind, host, GOOD | change)
    with pytest.raises(ControlUnreadable):
        br.open_bad_releases(store)


def test_record_refuses_an_unknown_kind_or_cause(store):
    with pytest.raises(ValueError):
        _record(store, kind="stale")
    with pytest.raises(ValueError):
        _record(store, cause="maybe")
    assert store.ledger(kinds={br.SET}) == []
