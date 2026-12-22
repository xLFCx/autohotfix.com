# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""0020 (amended 2026-12-22): an `npm ls` problem that was there before the install is not new
because the updated package's version is in its text. Documents are shaped as npm 12 prints them."""

from __future__ import annotations

import json

import pytest

from tests.lanes.test_npm_lane import Script, _restore_entries, do_apply, ok, step

AT = "/srv/exampleapp/node_modules/examplepkg"
PLUG = '"^1.0.0 <1.2" from node_modules/plug'


def ls(version, *froms, extra=()):
    """`npm ls --all --json` with examplepkg rejected by each of ``froms``."""
    text = f"invalid: examplepkg@{version} {AT}"
    item = {"version": version, "invalid": ", ".join(froms), "problems": [text]}
    deps = {"plug": {"version": "1.0.0", "dependencies": {"examplepkg": item}}, "examplepkg": item}
    doc = {"name": "x", "problems": [text, *extra], "dependencies": deps}
    return ok(json.dumps(doc).encode(), rc=1)


def flat(*problems):
    return ok(json.dumps({"problems": list(problems)}).encode(), rc=1)


def go(before, after, *, new):
    s = Script().result("ls_before", before).result("ls_after", after)
    if new:
        _restore_entries(s, "ls_after")
    res, _ = do_apply(s)
    assert step(res, "dependency_check").ok is not new, res.steps
    assert res.outcome == ("failed" if new else "passed")
    return step(res, "dependency_check").detail


def test_old_peer_problem_at_the_new_version_is_not_new():
    assert go(ls("1.2.0", PLUG), ls("1.2.3", PLUG), new=False) == "no new problems (1 existing)"


def test_same_requirer_with_another_range_is_the_same_problem():
    go(ls("1.2.0", PLUG), ls("1.2.3", '"^1.1.0 <1.2" from node_modules/plug'), new=False)


def test_a_second_requirer_that_rejects_the_new_version_is_new():
    after = ls("1.2.3", PLUG, '"1.2.0" from the root project')
    assert "examplepkg@1.2.3" in go(ls("1.2.0", PLUG), after, new=True)


def test_another_requirer_instead_of_the_old_one_is_new():
    go(ls("1.2.0", PLUG), ls("1.2.3", '"1.2.0" from node_modules/other'), new=True)


def test_requirers_are_collected_from_every_place_in_the_tree():
    """npm shows a deduped package with only the requirers it had seen by then."""
    both = f'{PLUG}, "1.0.0" from node_modules/@s/late'
    text = f"invalid: examplepkg@1.2.3 {AT}"
    first = {"version": "1.2.3", "invalid": PLUG, "problems": [text]}
    doc = {"problems": [text], "dependencies": {
        "a": {"dependencies": {"examplepkg": first}}, "examplepkg": first | {"invalid": both}}}  # fmt: skip
    go(ls("1.2.0", PLUG), ok(json.dumps(doc).encode(), rc=1), new=True)


@pytest.mark.parametrize("why", [None, "", "no reason given", 5])
def test_invalid_without_a_readable_requirer_is_compared_as_written(why):
    text = f"invalid: examplepkg@1.2.3 {AT}"
    item = {"version": "1.2.3", "problems": [text]} | ({} if why is None else {"invalid": why})
    doc = {"problems": [text], "dependencies": {"examplepkg": item}}
    go(ls("1.2.0", PLUG), ok(json.dumps(doc).encode(), rc=1), new=True)


def test_missing_of_the_updated_requirer_is_not_new():
    before = flat("missing: @s/gone@^1, required by examplepkg@1.2.0")
    go(before, flat("missing: @s/gone@^1 || ^2, required by examplepkg@1.2.3"), new=False)


def test_missing_for_another_requirer_or_one_more_is_new():
    one = "missing: gone@^1, required by examplepkg@1.2.0"
    go(flat(one), flat("missing: gone@^1, required by plug@1.0.0"), new=True)
    go(flat(one), flat(one, "missing: gone@^1, required by examplepkg@1.2.3"), new=True)


def test_extraneous_at_the_same_path_is_not_new_and_at_another_is():
    before = flat(f"extraneous: examplepkg@1.2.0 {AT}")
    go(before, flat(f"extraneous: examplepkg@1.2.3 {AT}"), new=False)
    go(before, flat(f"extraneous: examplepkg@1.2.3 {AT}2"), new=True)
