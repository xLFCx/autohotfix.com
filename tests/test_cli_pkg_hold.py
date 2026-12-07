# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`pkg-hold set|release|list` (decision 0081 r4)."""

from __future__ import annotations

import json

import pytest

from autohotfix import cli
from autohotfix.state import pkg_holds as ph
from autohotfix.state.store import Store
from tests.test_cli import TREE, env  # noqa: F401 - the shared lane fixture

WHO = ("--by", "op", "--reason", "upstream bug")


def _ph(env, capsys, action, *args):  # noqa: F811
    code = cli.main(
        ["pkg-hold", action, "--state", str(env.state), "--config-dir", str(env.cfg), *args]
    )
    out, err = capsys.readouterr()
    return code, out, err


def _set(env, capsys, tree=TREE, pkg="Foo_Bar", for_="7d", host="web1"):  # noqa: F811
    return _ph(env, capsys, "set", "--host", host, "--tree", tree, "--package", pkg,
               "--for", for_, *WHO)  # fmt: skip


def _kinds(env):  # noqa: F811
    s = Store(env.state)
    try:
        return [r.kind for r in s.ledger(kinds=frozenset({ph.SET, ph.RELEASE, ph.EXPIRED}))]
    finally:
        s.close()


def test_set_list_release_round_trip(env, capsys):  # noqa: F811
    code, out, _ = _set(env, capsys)
    assert code == 0 and json.loads(out)["package"] == "foo-bar"
    code, out, _ = _ph(env, capsys, "list")
    (row,) = json.loads(out)
    assert (row["host"], row["tree"], row["package"]) == ("web1", TREE, "foo-bar")
    assert row["by"] == "op" and row["reason"] == "upstream bug" and row["until"]
    rel = _ph(
        env, capsys, "release", "--host", "web1", "--tree", TREE, "--package", "foo_bar", *WHO
    )
    assert rel[0] == 0
    assert json.loads(_ph(env, capsys, "list")[1]) == []
    assert _kinds(env) == [ph.SET, ph.RELEASE]


def test_release_with_nothing_open_refused(env, capsys):  # noqa: F811
    code, _, err = _ph(env, capsys, "release", "--host", "web1", "--tree", TREE,
                       "--package", "x", *WHO)  # fmt: skip
    assert code == 2 and "no open package hold" in err and _kinds(env) == []


def test_cap_30_days(env, capsys):  # noqa: F811
    assert _set(env, capsys, for_="30d")[0] == 0
    with pytest.raises(SystemExit) as e:  # argparse refuses the value
        _set(env, capsys, pkg="other", for_="31d")
    assert e.value.code == 2
    assert _kinds(env) == [ph.SET]


def test_cap_30_days_in_action(env):  # noqa: F811
    from datetime import UTC, datetime, timedelta

    from autohotfix import actions
    from autohotfix.config import load_live

    cfg = load_live(env.cfg)[1]
    s = Store(env.state)
    try:
        now = datetime(2026, 12, 6, tzinfo=UTC)
        who = actions.Who("op", "r")
        assert (
            actions.pkg_hold_set(s, cfg, "web1", TREE, "p", timedelta(days=31), now, who, None).code
            == 2
        )
        assert (
            actions.pkg_hold_set(s, cfg, "web1", TREE, "p", timedelta(0), now, who, None).code == 2
        )
        assert (
            actions.pkg_hold_set(s, cfg, "web1", TREE, "p", timedelta(days=30), now, who, None).code
            == 0
        )
    finally:
        s.close()


def test_unknown_tree_refused(env, capsys):  # noqa: F811
    code, _, err = _set(env, capsys, tree="/srv/nope")
    assert code == 2 and "no tree" in err and _kinds(env) == []


def test_unknown_host_refused(env, capsys):  # noqa: F811
    code, _, err = _set(env, capsys, host="nohost")
    assert code == 2 and "unknown host" in err and _kinds(env) == []


def test_apt_tree_ok(env, capsys):  # noqa: F811
    code, out, _ = _set(env, capsys, tree="apt", pkg="LibFoo")
    assert code == 0 and json.loads(out)["package"] == "libfoo"


def test_shortening_refused(env, capsys):  # noqa: F811
    assert _set(env, capsys, for_="14d")[0] == 0
    code, _, err = _set(env, capsys, for_="1d")
    assert code == 2 and "release it first to shorten" in err
    assert _set(env, capsys, for_="30d")[0] == 0  # renewing longer is a new set
    assert _kinds(env) == [ph.SET, ph.SET]


def test_missing_by_or_package_is_exit_2(env, capsys):  # noqa: F811
    code, _, err = _ph(env, capsys, "set", "--host", "web1", "--tree", TREE, "--for", "1d")
    assert code == 2 and "--by" in err and _kinds(env) == []
    code, _, err = _ph(env, capsys, "set", "--host", "web1", "--tree", TREE, "--for", "1d", *WHO)
    assert code == 2 and "--package" in err


def test_unreadable_row_refuses_write(env, capsys):  # noqa: F811
    s = Store(env.state)
    s.ledger_append(ph.SET, "web1", {"tree": TREE})
    s.close()
    assert _set(env, capsys)[0] == 2
    assert _ph(env, capsys, "list")[0] == 2
    assert _kinds(env) == [ph.SET]


@pytest.mark.parametrize("bad", ["foo*", "fo?o", "foo[1]", "foo\x01", "foo\nbar", "-foo",
                                 ".foo", "a" * 215, "foo bar"])  # fmt: skip
def test_package_name_shape_refused_in_action(env, bad):  # noqa: F811
    """Task 5 ruling 4: the action itself refuses a wildcard, a control character or any name
    outside the board's package shape, so the CLI and the board refuse the same names."""
    from datetime import UTC, datetime, timedelta

    from autohotfix import actions
    from autohotfix.config import load_live

    cfg = load_live(env.cfg)[1]
    s = Store(env.state)
    try:
        now = datetime(2026, 12, 6, tzinfo=UTC)
        who = actions.Who("op", "r")
        r = actions.pkg_hold_set(s, cfg, "web1", TREE, bad, timedelta(days=1), now, who, None)
        assert r.code == 2 and "package" in r.out
        r = actions.pkg_hold_release(s, cfg, "web1", TREE, bad, now, who, None)
        assert r.code == 2 and "package" in r.out
    finally:
        s.close()
    assert _kinds(env) == []


def test_package_name_shape_accepts_scoped_npm_and_apt_names(env, capsys):  # noqa: F811
    assert _set(env, capsys, tree="apt", pkg="libstdc++6")[0] == 0
    assert _set(env, capsys, tree="apt", pkg="python3.13-minimal")[0] == 0


# ---- final review M3: a package hold whose tree or host left the config stays releasable ----

GONE = "/srv/removed-tree"


def _stored(env, host, tree, package="foo-bar"):  # noqa: F811
    """A package hold as it was set while the tree (or host) was still configured."""
    s = Store(env.state)
    try:
        s.ledger_append(ph.SET, host, {"tree": tree, "package": package, "by": "op",
                                       "reason": "r", "until": "2099-01-01T00:00:00+00:00"})  # fmt: skip
    finally:
        s.close()


def _release(env, capsys, host, tree, pkg="foo-bar"):  # noqa: F811
    return _ph(env, capsys, "release", "--host", host, "--tree", tree, "--package", pkg, *WHO)


@pytest.mark.parametrize("host,tree", [("web1", GONE), ("gonehost", TREE), ("gonehost", "apt")])
def test_release_of_a_removed_tree_or_host_with_an_exact_open_hold(env, capsys, host, tree):  # noqa: F811
    _stored(env, host, tree)
    code, out, err = _release(env, capsys, host, tree)
    assert code == 0, err
    assert json.loads(out)["released"] == "foo-bar"
    assert json.loads(_ph(env, capsys, "list")[1]) == []
    assert _kinds(env) == [ph.SET, ph.RELEASE]


@pytest.mark.parametrize("host,tree,pkg", [("web1", GONE, "foo-baz"), ("gonehost", TREE, "foo-bar"),
                                           ("web1", "/srv/other-gone", "foo-bar"),
                                           ("web1", GONE, "foo*")])  # fmt: skip
def test_release_of_a_removed_scope_needs_that_exact_open_hold(env, capsys, host, tree, pkg):  # noqa: F811
    _stored(env, "web1", GONE)
    code, _, err = _release(env, capsys, host, tree, pkg)
    assert code == 2 and _kinds(env) == [ph.SET]
    if pkg != "foo*":
        assert "no open package hold" in err


def test_set_on_a_removed_tree_or_host_is_still_refused(env, capsys):  # noqa: F811
    _stored(env, "web1", GONE)
    assert _set(env, capsys, tree=GONE)[0] == 2
    assert _set(env, capsys, host="gonehost")[0] == 2
    assert _kinds(env) == [ph.SET]
