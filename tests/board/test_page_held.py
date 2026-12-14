# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Held upstream section (Home, host page) and the package hold forms (decision 0081 r3,
r4; 0068 r7 redaction; 0021 cannot tell; 0069 actions)."""

from __future__ import annotations

import re

from autohotfix import _commands
from autohotfix.board import page_home, page_hosts
from autohotfix.board.html import esc as html_esc
from autohotfix.state import bad_releases as br
from autohotfix.state import pkg_holds as ph
from autohotfix.state.seen import mark_seen
from tests.board._pages_env import APP, NOW, app_client, make, render
from tests.test_cli_explain import _row, _summary

BY, WHY = "alex-example", "upstream bug"
UNTIL = "2026-12-10T12:00:00+00:00"
BLOCK = "blocked by examplecore 2.0 requires examplelib<3"
VULN = "known vulnerability CVE-2099-0001; no fixed release"


def _h(host, name, why, status="held_upstream", unfixed=(), tree=APP):
    return _row(host, name, status, why) | {"tree": tree, "unfixed": list(unfixed),
                                            "vulns": list(unfixed)}  # fmt: skip


def _hold(env, host="web1", tree=APP, package="foo-bar", reason=WHY, until=UNTIL, by="op"):
    env.append(ph.SET, host, {"tree": tree, "package": package, "by": by, "reason": reason,
                              "until": until})  # fmt: skip


def _home(env):
    status, body = render(env, page_home.render)
    assert status == 200
    return body


def _section(body: str, title: str) -> str:
    return body.split(f"<h2>{title}</h2>", 1)[1].split("<h2>", 1)[0]


def _unesc(s: str) -> str:
    return s.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")


def test_home_section_after_automatic_and_not_in_needs_you(tmp_path):
    env = make(tmp_path)
    _summary(env, [
        _h("web1", "examplelib", BLOCK),
        _h("web2", "examplelib", f"{BLOCK}; more"),
        _row("web1", "otherlib", "refused", "why-refused"),
        _row("web1", "waitlib", "wait", "why-wait"),
    ])  # fmt: skip
    body = _home(env)
    assert body.index("<h2>Automatic</h2>") < body.index("<h2>Held upstream</h2>")
    assert body.index("<h2>Held upstream</h2>") < body.index("<h2>Applied in the last 24 h</h2>")
    held = _section(body, "Held upstream")
    assert "<p>1 blocker(s) hold back 2 update(s)</p>" in held
    assert _unesc(BLOCK) in _unesc(held) and "by itself when the pin moves" in held
    for col in ("Held by", "Package", "Hosts / trees", "Held at → available", "Since", "Clears"):
        assert f"<th>{col}</th>" in held
    assert "examplecore" not in _section(body, "Needs you")
    assert "examplecore" not in _section(body, "Automatic")


def test_empty_section_says_nothing_held_upstream(tmp_path):
    env = make(tmp_path)
    _summary(env, [_row("web1", "waitlib", "wait", "why-wait")])
    assert "<p>nothing held upstream</p>" in _section(_home(env), "Held upstream")


def test_header_counts_blockers_and_updates_and_vuln_class(tmp_path):
    env = make(tmp_path)
    _hold(env)
    _summary(env, [
        _h("web1", "examplelib", BLOCK),
        _h("web2", "examplelib", BLOCK),
        _h("web1", "vulnlib", VULN, unfixed=["CVE-2099-0001"]),
        _h("web1", "foo_bar", "package hold by op until 2026-12-10 12:00 UTC: upstream bug"),
    ])  # fmt: skip
    held = _section(_home(env), "Held upstream")
    assert "<p>3 blocker(s) hold back 4 update(s)</p>" in held
    order = [held.index(s) for s in ("no fixed release of vulnlib yet", "package hold by op",
                                     "blocked by examplecore")]  # fmt: skip
    assert order == sorted(order)
    assert len(re.findall(r'<tr class="held-vuln">', held)) == 1
    assert "by itself when a fixed release appears" in held


def test_since_is_the_earliest_first_seen(tmp_path):
    from datetime import UTC, datetime

    env = make(tmp_path)
    s = env.store()
    try:
        mark_seen(s, "web1", [("web1", APP, "examplelib")], datetime(2026, 11, 2, tzinfo=UTC))
        mark_seen(s, "web2", [("web2", APP, "examplelib")], datetime(2026, 11, 1, tzinfo=UTC))
    finally:
        s.close()
    _summary(env, [_h("web1", "examplelib", BLOCK), _h("web2", "examplelib", BLOCK)])
    assert "2026-11-01T00:00:00+00:00" in _section(_home(env), "Held upstream")


def test_package_hold_group_has_its_release_form(tmp_path):
    env = make(tmp_path)
    _hold(env)
    _hold(env, package="other")
    held = _section(_home(env), "Held upstream")
    assert "<p>2 blocker(s) hold back 0 update(s)</p>" in held
    forms = re.findall(r'<form class="act" method="post" action="/act/pkg_hold_release">.*?</form>',
                       held)  # fmt: skip
    assert len(forms) == 2
    assert '<input type="hidden" name="name" value="foo-bar">' in forms[0]
    assert f'<input type="hidden" name="tree" value="{APP}">' in forms[0]
    assert '<input type="hidden" name="host" value="web1">' in forms[0]
    assert _commands.pkg_hold_release("web1", APP, "foo-bar") in _unesc(held)
    assert "at 2026-12-10 12:00 UTC, or Release" in held


def test_unreadable_package_holds_cannot_tell_and_no_forms(tmp_path):
    """Ruling 6, decision 0021: a bad package-hold row is "cannot tell" for the section, never
    "nothing held upstream"; no Hold or Release form is offered. The rest of Home renders."""
    env = make(tmp_path)
    env.append(ph.SET, "web1", {"tree": APP})  # no package, by, reason, until
    _summary(env, [_row("web1", "examplelib", "needs_you", "why-needs")])
    body = _home(env)
    held = _section(body, "Held upstream")
    assert "cannot tell" in held and "nothing held upstream" not in held
    assert "pkg_hold_set" not in body and "pkg_hold_release" not in body
    assert "why-needs" in _section(body, "Needs you")


def test_hold_form_on_needs_you_and_automatic_rows(tmp_path):
    env = make(tmp_path)
    _summary(env, [
        _row("web1", "needlib", "needs_you", "why-needs"),
        _row("web2", "waitlib", "wait", "why-wait"),
        _row("web1", "dnrlib", "did_not_run", "why-dnr"),
        _row("web1", "bad*name", "wait", "why-bad"),
    ])  # fmt: skip
    body = _home(env)
    needs, auto = _section(body, "Needs you"), _section(body, "Automatic")
    assert needs.count('action="/act/pkg_hold_set"') == 1
    assert '<input type="hidden" name="name" value="needlib">' in needs
    assert auto.count('action="/act/pkg_hold_set"') == 1  # never for a name of another shape
    assert '<input type="hidden" name="name" value="waitlib">' in auto
    assert "pkg_hold_set" not in _section(body, "Did not run")
    form = re.search(r"<form[^>]*pkg_hold_set.*?</form>", needs)[0]
    assert '<select name="hold_for">' in form and "at most 30 days" in form
    for k in ("1d", "7d", "14d", "30d"):
        assert f'<option value="{k}">' in form
    assert 'name="by"' in form and 'name="reason"' in form and "<script" not in body.lower()


def _apt_outcome(env, host, watch):
    env.append("apt_outcome", host, {"host": host, "at": "x", "pending": [],
                                     "mode": {"watch": watch, "why": "w", "last_run": None,
                                              "next_run": None},
                                     "counts": {"security": 1, "regular": 0}})  # fmt: skip


def test_apt_watch_host_has_no_apt_hold_form_and_a_note(tmp_path):
    """Ruling 5: unattended-upgrades installs on a watch host, so its apt rows offer no Hold and
    its apt package hold carries the note. A host where autohotfix installs apt keeps both."""
    env = make(tmp_path)
    _apt_outcome(env, "web1", True)
    _apt_outcome(env, "web2", False)
    _hold(env, host="web1", tree="apt", package="libfoo")
    _hold(env, host="web2", tree="apt", package="libbar")
    _summary(env, [
        _row("web1", "libfoo1", "apt_watch", "w") | {"tree": "apt"},
        _row("web2", "libbar1", "wait", "w") | {"tree": "apt"},
    ])  # fmt: skip
    body = _home(env)
    auto = _section(body, "Automatic")
    assert '<input type="hidden" name="name" value="libfoo1">' not in auto
    assert '<input type="hidden" name="name" value="libbar1">' in auto
    held = _section(body, "Held upstream")
    note = "has no effect while unattended-upgrades installs apt updates on this host"
    assert held.count(note) == 1
    web1 = next(tr for tr in re.findall(r"<tr.*?</tr>", held) if "libfoo" in tr)
    assert note in web1


def test_host_page_shows_that_hosts_groups_and_forms(tmp_path):
    env = make(tmp_path)
    _hold(env, host="web2", package="theirs")
    _summary(env, [
        _h("web1", "examplelib", BLOCK),
        _h("web2", "otherlib", "blocked by somethingelse 1 requires otherlib<2"),
        _row("web1", "waitlib", "wait", "why-wait"),
    ])  # fmt: skip
    _, body = render(env, page_hosts.render_one, {"id": "web1"})
    held = _section(body, "Held upstream")
    assert "<p>1 blocker(s) hold back 1 update(s)</p>" in held
    assert "examplecore" in held and "somethingelse" not in held and "theirs" not in held
    assert 'name="back" value="/hosts/web1"' in body
    assert '<input type="hidden" name="name" value="waitlib">' in body


def test_blocker_text_redacted(tmp_path):
    """0068 r7: every cell of the section goes through the board's redaction, the hold's
    person and reason too."""
    env = make(tmp_path)
    _hold(env, reason="see 192.0.2.10 for why", by="op@192.0.2.11")
    _summary(env, [_h("web1", "examplelib", "blocked by x at 192.0.2.10 needs examplelib<2")])
    held = _section(_home(env), "Held upstream")
    assert "192.0.2.10" not in held and "192.0.2.11" not in held
    assert "&lt;address of web1&gt;" in held and "&lt;address of web2&gt;" in held


# --- the actions through POST /act (0069) ------------------------------------------------------


def _csrf(c) -> str:
    return c.ctx.sessions.get(c.cookies["ahf_session"]).csrf


def _post(c, action, **fields):
    form = {"csrf": _csrf(c), "by": BY, "reason": WHY, "back": "/"} | fields
    return c.call("POST", f"/act/{action}", form)


def _msg(c, r) -> str:
    assert r["status"] == 303, r
    loc = next(v for k, v in r["headers"] if k == "Location")
    page = c.call("GET", loc)
    m = re.search(r'<p class="message" role="status">(.*?)</p>', page["body"])
    return m[1] if m else ""


def _rows(env):
    return [(r.kind, r.payload) for r in env.rows() if r.kind in (ph.SET, ph.RELEASE)]


def test_set_and_release_through_the_board(tmp_path):
    env = make(tmp_path)
    c = app_client(env, tmp_path)
    r = _post(c, "pkg_hold_set", host="web1", tree=APP, name="Foo_Bar", hold_for="7d")
    msg = _msg(c, r)
    assert msg.startswith("done: package hold on foo-bar in web1 ") and "until" in msg
    ((kind, p),) = _rows(env)
    assert kind == ph.SET and p["package"] == "foo-bar" and p["via"] == "board"
    assert (p["by"], p["reason"]) == (BY, WHY)
    r = _post(c, "pkg_hold_release", host="web1", tree=APP, name="foo-bar", back="/hosts/web1")
    assert next(v for k, v in r["headers"] if k == "Location") == "/hosts/web1"
    assert _msg(c, r).startswith("done: released the package hold on foo-bar in web1 ")
    assert [k for k, _ in _rows(env)] == [ph.SET, ph.RELEASE]
    r = _post(c, "pkg_hold_release", host="web1", tree=APP, name="foo-bar")
    assert _msg(c, r).startswith("refused: no open package hold")


def test_bad_fields_are_400_and_write_nothing(tmp_path):
    env = make(tmp_path)
    c = app_client(env, tmp_path)
    ok = {"host": "web1", "tree": APP, "name": "foo", "hold_for": "7d"}
    bad = (("hold_for", "31d"), ("hold_for", "60d"), ("name", "foo*"), ("name", "fo?o"),
           ("name", "foo[1]"), ("name", "a\x01"), ("tree", "/srv/nope"), ("tree", "relative"),
           ("host", "web9"))  # fmt: skip
    for field, value in bad:
        r = _post(c, "pkg_hold_set", **(ok | {field: value}))
        assert r["status"] == 400 and f"bad request: {field}" in r["body"], (field, value)
    form = {"csrf": _csrf(c), "reason": WHY, "back": "/"} | ok  # no by
    assert c.call("POST", "/act/pkg_hold_set", form)["status"] == 400
    form = {"csrf": "forged", "by": BY, "reason": WHY, "back": "/"} | ok
    assert c.call("POST", "/act/pkg_hold_set", form)["status"] == 403
    assert _rows(env) == []


def test_apt_tree_through_the_board(tmp_path):
    env = make(tmp_path)
    c = app_client(env, tmp_path)
    r = _post(c, "pkg_hold_set", host="web2", tree="apt", name="libstdc++6", hold_for="30d")
    assert _msg(c, r).startswith("done: package hold on libstdc++6 in web2 apt")
    assert _rows(env)[0][1]["until"] == "2026-12-28T12:00:00+00:00"  # NOW + 30 days
    assert NOW.isoformat() == "2026-11-28T12:00:00+00:00"


# ---- final review I1/M2: a FIXABLE vulnerability is shown, marked and sorted first ----


def _fixable(h, ids):
    return h | {"vulns": list(ids), "unfixed": []}


def test_package_held_package_with_a_fixable_cve_is_marked_first_with_its_ids(tmp_path):
    """I1 scenario (a): a person package-holds foo-bar, then OSV publishes CVE-2099-0007 fixed
    in the target. The group is marked held-vuln, sorts before a bigger package hold, and the
    id is shown; holding stops the install, never the warning."""
    env = make(tmp_path)
    _hold(env)
    _hold(env, package="aaa")
    hw = "package hold by op until 2026-12-10 12:00 UTC: upstream bug"
    _summary(env, [
        _h("web1", "aaa", hw),
        _h("web1", "pullsaaa", f"would pull in held package aaa ({hw})"),
        _fixable(_h("web1", "foo_bar", f"{hw}; 2.0 would fix CVE-2099-0007"), ["CVE-2099-0007"]),
    ])  # fmt: skip
    held = _section(_home(env), "Held upstream")
    rows = re.findall(r"<tr[ >].*?</tr>", held.split("<tbody>", 1)[1])
    assert len(rows) == 2
    assert rows[0].startswith('<tr class="held-vuln">') and "foo-bar" in rows[0]
    assert "CVE-2099-0007" in rows[0]
    assert not rows[1].startswith('<tr class="held-vuln">') and "CVE" not in rows[1]


def test_pin_blocked_package_with_a_fixable_cve_is_marked_first_with_its_ids(tmp_path):
    """I1 scenario (b), the 0.1.4 regression: a vulnerable pip package whose fix another
    package's pin blocks. It was a refused Needs you row naming the CVE; now it is a held-vuln
    group, sorted before every unmarked group, with the id shown."""
    env = make(tmp_path)
    _hold(env)
    _summary(env, [
        _h("web1", "foo_bar", "package hold by op until 2026-12-10 12:00 UTC: upstream bug"),
        _h("web1", "zlib", "blocked by aaa 1.0 requires zlib<2"),
        _h("web2", "zlib", "blocked by aaa 1.0 requires zlib<2"),
        _fixable(_h("web1", "bar", f"{BLOCK}; 2.0 fixes CVE-2099-0008"), ["CVE-2099-0008"]),
    ])  # fmt: skip
    held = _section(_home(env), "Held upstream")
    rows = re.findall(r"<tr[ >].*?</tr>", held.split("<tbody>", 1)[1])
    assert rows[0].startswith('<tr class="held-vuln">')
    assert "CVE-2099-0008" in rows[0] and "examplecore" in _unesc(rows[0])
    assert len(re.findall(r'<tr class="held-vuln">', held)) == 1
    assert "CVE-2099-0008" not in _section(_home(env), "Needs you")


def test_unfixed_group_blocker_names_its_ids(tmp_path):
    """Spec r3 table: "no fixed release of foo yet (CVE-…)"."""
    env = make(tmp_path)
    _summary(env, [_h("web1", "vulnlib", VULN, unfixed=["CVE-2099-0001"])])
    held = _section(_home(env), "Held upstream")
    assert "no fixed release of vulnlib yet (CVE-2099-0001)" in held


# ---- final review M3: a package hold whose tree or host left the config stays releasable ----

GONE = "/srv/removed-tree"


def test_package_hold_of_a_removed_tree_or_host_is_listed_with_its_release(tmp_path):
    env = make(tmp_path)
    _hold(env, tree=GONE)
    _hold(env, host="gonehost", package="other")
    held = _section(_home(env), "Held upstream")
    assert "<p>2 blocker(s) hold back 0 update(s)</p>" in held
    forms = re.findall(r'<form class="act" method="post" action="/act/pkg_hold_release">.*?</form>',
                       held)  # fmt: skip
    assert len(forms) == 2
    assert any(f'name="tree" value="{GONE}"' in f for f in forms)
    assert any('name="host" value="gonehost"' in f for f in forms)


def test_release_of_a_removed_tree_or_host_through_the_board(tmp_path):
    env = make(tmp_path)
    _hold(env, tree=GONE)
    _hold(env, host="gonehost", package="other")
    c = app_client(env, tmp_path)
    r = _post(c, "pkg_hold_release", host="web1", tree=GONE, name="foo-bar")
    assert _msg(c, r).startswith("done: released the package hold on foo-bar in web1 ")
    r = _post(c, "pkg_hold_release", host="gonehost", tree=APP, name="other")
    assert _msg(c, r).startswith("done: released the package hold on other in gonehost ")
    assert [k for k, _ in _rows(env)] == [ph.SET, ph.SET, ph.RELEASE, ph.RELEASE]
    r = _post(c, "pkg_hold_release", host="web1", tree=GONE, name="foo-bar")  # nothing open now
    assert _msg(c, r).startswith("refused: no open package hold")
    for f, v in (("tree", GONE), ("host", "gonehost")):  # set still needs a configured scope
        ok = {"host": "web1", "tree": APP, "name": "foo-bar", "hold_for": "7d"}
        r = _post(c, "pkg_hold_set", **(ok | {f: v}))
        assert r["status"] == 400 and f"bad request: {f}" in r["body"]
    assert len(_rows(env)) == 4


def test_release_command_starts_its_own_line_in_the_clears_cell(tmp_path):
    # 0.1.5 rendered "…, or Releaseautohotfix pkg-hold release …": the command ran on from the text
    env = make(tmp_path)
    _hold(env)
    held = _section(_home(env), "Held upstream")
    cmd = html_esc(_commands.pkg_hold_release("web1", APP, "foo-bar"))
    assert f'or Release<div class="release"><code>{cmd}</code><form class="act"' in held


# --- decision 0082: bad releases in the Held upstream section ----------------------------------


def _bad(env, host="web1", package="opentelemetry-api", version="1.46.0", tree=APP):
    env.append(br.SET, host, {"kind": "pip", "package": package, "version": version,
                              "old": "1.45.0", "tree": tree, "tag": "run-1",
                              "cause": "rolled_back", "by": "autohotfix", "reason": "r"})  # fmt: skip


def test_bad_release_group_with_rows_clears_and_release_form(tmp_path):
    """decision 0082: one group per bad release, the rows it holds on other hosts joined by
    its why; Clears says it lifts by itself on a newer release, or Release."""
    env = make(tmp_path)
    _bad(env)
    why = f"bad release: opentelemetry-api 1.46.0 was rolled back on web1 {APP} at 2026-11-24"
    _summary(env, [_h("web2", "opentelemetry-api", why),
                   _h("web2", "web-framework",
                      f"would pull in held package opentelemetry-api ({why})")])  # fmt: skip
    held = _section(_home(env), "Held upstream")
    assert "<p>1 blocker(s) hold back 2 update(s)</p>" in held
    assert "by itself when a newer release is out, or Release" in held
    assert 'or Release<div class="release"><code>' in held  # its own line, as pkg holds
    (form,) = re.findall(
        r'<form class="act" method="post" action="/act/bad_release_release">.*?</form>', held
    )
    assert '<input type="hidden" name="kind" value="pip">' in form
    assert '<input type="hidden" name="name" value="opentelemetry-api">' in form
    assert '<input type="hidden" name="version" value="1.46.0">' in form
    assert _commands.bad_release_release("pip", "opentelemetry-api", "1.46.0") in _unesc(held)


def test_bad_release_on_host_pages(tmp_path):
    """decision 0082: a host page lists a bad release with no row only on the host that
    rolled it back."""
    env = make(tmp_path)
    _bad(env)
    _summary(env, [_row("web1", "waitlib", "wait", "why-wait")])
    _, one = render(env, page_hosts.render_one, {"id": "web1"})
    _, two = render(env, page_hosts.render_one, {"id": "web2"})
    assert "bad release: opentelemetry-api 1.46.0" in _section(one, "Held upstream")
    assert "<p>nothing held upstream</p>" in _section(two, "Held upstream")


def test_unreadable_bad_releases_cannot_tell_and_no_forms(tmp_path):
    """decision 0021: a bad-release row of the wrong shape is "cannot tell", never "nothing
    held upstream", and no Hold or Release form is offered."""
    env = make(tmp_path)
    env.append(br.SET, "web1", {"kind": "pip"})
    _summary(env, [_row("web1", "examplelib", "needs_you", "why-needs")])
    body = _home(env)
    held = _section(body, "Held upstream")
    assert "cannot tell: bad releases unreadable: ledger row" in held
    assert "pkg_hold_set" not in body and "bad_release_release" not in body


def test_bad_release_release_through_the_board(tmp_path):
    env = make(tmp_path)
    _bad(env)
    c = app_client(env, tmp_path)
    r = _post(c, "bad_release_release", kind="pip", name="OpenTelemetry_API", version="1.46")
    assert _msg(c, r) == "done: released the bad release opentelemetry-api==1.46.0 (pip)"
    rel = [r for r in env.rows() if r.kind == br.RELEASE]
    assert len(rel) == 1 and rel[0].payload["via"] == "board" and rel[0].host_id is None
    r = _post(c, "bad_release_release", kind="pip", name="opentelemetry-api", version="1.46.0")
    assert _msg(c, r).startswith("refused: no open bad release")
    ok = {"kind": "pip", "name": "opentelemetry-api", "version": "1.46.0"}
    for field, value in (("kind", "deb"), ("name", "foo*"), ("version", "1 2")):
        r = _post(c, "bad_release_release", **(ok | {field: value}))
        assert r["status"] == 400 and f"bad request: {field}" in r["body"], (field, value)
