# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The action forms on Home and Hosts (decision 0069 r1, spec 8; pages of 0068 r2, r3)."""

from __future__ import annotations

import re
from html.parser import HTMLParser

from autohotfix import actions
from autohotfix.board import html, page_home, page_hosts, page_proposals
from autohotfix.state.controls import KILL_SET, PAUSE
from tests.board._pages_env import app_client, make, render
from tests.engine.test_run import APP, _doc, _host


class _Forms(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.forms.append({"action": a.get("action"), "fields": {}, "attrs": []})
        elif tag in ("input", "select") and self.forms and "name" in a:
            self.forms[-1]["fields"][a["name"]] = a.get("value", "")
            self.forms[-1]["attrs"].append((tag, a))
        elif tag == "option" and self.forms:
            self.forms[-1].setdefault("options", []).append(a.get("value"))
        elif tag == "button" and self.forms:
            self.forms[-1].setdefault("buttons", []).append(a.get("formaction"))
            self.forms[-1].setdefault("button_attrs", []).append(a)


def _forms(body: str) -> list[dict]:
    p = _Forms()
    p.feed(body)
    return [f for f in p.forms if f["action"] != "/logout"]


def _names(body: str) -> list[str]:
    return [f["action"].removeprefix("/act/") for f in _forms(body)]


def _seed(env, ledger_pause=True):
    env.append("host_hold", "web1", {"host": "web1", "tag": "t1", "reason": "rollback failed"})
    env.append("breaker_tripped", None, {"count": 5, "window_h": 24})
    if ledger_pause:
        env.append(PAUSE, "web2", {"until": "2026-11-29T00:00:00+00:00", "by": "a", "reason": "r"})


def test_home_forms_match_state(tmp_path):
    """0069 r1, 0068 r2: a form shows only when its action can apply: kill set while clear,
    kill clear while set, breaker resume only when tripped, hold and ledger-pause release."""
    env = make(tmp_path)
    _, body = render(env, page_home.render)
    assert _names(body) == ["kill_set"]
    (tmp_path / "x").mkdir()
    env2 = make(tmp_path / "x")
    _seed(env2)
    _, body = render(env2, page_home.render)
    assert sorted(_names(body)) == ["breaker_resume", "hold_release", "kill_set", "pause_release"]
    (tmp_path / "y").mkdir()
    env3 = make(tmp_path / "y")
    env3.append(KILL_SET, None, {"by": "op1", "reason": "r"})
    _, body = render(env3, page_home.render)
    assert _names(body) == ["kill_clear"]
    for f in _forms(body):
        assert f["fields"]["back"] == "/" and f["fields"]["csrf"] == "tok"


def test_hosts_pause_form_has_four_lengths(tmp_path):
    """0069 r1, 0068 r3: a host with no ledger pause gets a pause form with the four lengths,
    required by/reason (maxlength 200, no prefill); back is /hosts, and /hosts/<id> on a host page."""
    env = make(tmp_path)
    _, body = render(env, page_hosts.render_list)
    forms = _forms(body)
    assert [f["action"] for f in forms] == ["/act/pause_set"] * 2
    assert forms[0]["options"] == list(actions.PAUSE_FOR)
    assert forms[0]["fields"]["back"] == "/hosts"
    attrs = {a["name"]: a for t, a in forms[0]["attrs"] if t == "input"}
    for n in ("by", "reason"):
        assert "required" in attrs[n] and attrs[n]["maxlength"] == "200"
        assert attrs[n]["autocomplete"] == "off" and "value" not in attrs[n]
    _, one = render(env, page_hosts.render_one, {"id": "web2"})
    f = _forms(one)[0]  # then the onboarding forms of launch review B8 (page_host_forms)
    assert f["action"] == "/act/pause_set"
    assert f["fields"]["back"] == "/hosts/web2" and f["fields"]["host"] == "web2"


B8 = ("unit_set", "reboot_policy", "watch_set", "reboot_now", "revert")  # page_host_forms


def test_hosts_release_forms_follow_state(tmp_path):
    """0069 r1: a ledger pause swaps the pause form for a release form; a hold adds its release."""
    env = make(tmp_path)
    _seed(env)
    _, one = render(env, page_hosts.render_one, {"id": "web2"})
    assert [n for n in _names(one) if n not in B8] == ["pause_release"]
    _, one = render(env, page_hosts.render_one, {"id": "web1"})
    assert [n for n in _names(one) if n not in B8] == ["pause_set", "hold_release"]


def test_config_pause_has_no_release_form(tmp_path):
    """0069 r1, 0045: a config pause keeps its text and gets no release form (it would refuse)."""
    # a config-source row, as the Held data would carry it (the live config pause path
    # is the same `source` field that pause_list reads)
    held = {"kill_switch": None, "breaker": None, "holds": [],
            "pauses": [{"host": "web1", "source": "config", "by": None, "reason": None,
                        "until": "2026-11-29T00:00:00+00:00"}]}  # fmt: skip
    out = page_home._held(held, "tok", {"web1"})
    assert "pause_release" not in out and "expires by itself" in out


def test_form_fields_escaped(tmp_path):
    """0069 r1: every attribute value and the label is escaped; no markup breaks out."""
    out = html.action_form("hold_release", {"host": '"><script>x</script>'}, "<b>", "t&k", "/")
    assert "<script>" not in out and "<b>" not in out and "&quot;&gt;&lt;script&gt;" in out
    assert "t&amp;k" in out


def test_page_still_has_no_script_tag(tmp_path):
    """0067 r6 (CSP has no script), 0069 r1: forms are plain, no script or handler anywhere."""
    env = make(tmp_path)
    _seed(env)
    for fn in (page_home.render, page_hosts.render_list):
        _, body = render(env, fn)
        assert "<script" not in body.lower()
        assert re.search(r"<[^>]*\son\w+\s*=", body) is None


def test_form_round_trip(tmp_path):
    """0069 r1, r2: the fields of a parsed Home form plus by and reason are accepted by
    POST /act: 303 and a ledger row. Same for the Hosts pause form."""
    env = make(tmp_path)
    c = app_client(env, tmp_path)
    before = len(env.rows())
    body = c.call("GET", "/")["body"]
    (f,) = _forms(body)
    assert f["action"] == "/act/kill_set"
    r = c.call("POST", f["action"], {**f["fields"], "by": "alex-example", "reason": "test"})
    assert r["status"] == 303 and len(env.rows()) == before + 1
    body = c.call("GET", "/hosts")["body"]
    f = _forms(body)[0]
    assert f["action"] == "/act/pause_set"
    r = c.call(
        "POST", f["action"], {**f["fields"], "for": "1h", "by": "alex-example", "reason": "x"}
    )
    assert r["status"] == 303 and len(env.rows()) == before + 2


def test_no_forms_for_a_host_out_of_the_config(tmp_path):
    """0069 r4 (a host outside the config is 400), 0068 r2: a host in the ledger but not the
    config keeps its rows and CLI commands on Home but gets no form."""
    env = make(tmp_path)
    env.append("host_hold", "gone1", {"host": "gone1", "tag": "t1", "reason": "rollback failed"})
    env.append(PAUSE, "gone1", {"until": "2026-11-29T00:00:00+00:00", "by": "a", "reason": "r"})
    env.append("change_started", "gone1", {"host": "gone1", "tag": "t0", "tree": APP})
    env.append("change_pip", "gone1", {"outcome": "failed", "all_checks_ran": True,
                                       "mode": "apply", "tag": "t0"})  # fmt: skip
    _, body = render(env, page_home.render)
    assert "gone1" in body and "hold release" in body
    assert [n for n in _names(body) if n != "kill_set"] == []


def test_forms_post_the_real_host_id_when_id_equals_address(tmp_path):
    """0068 r7, 0069 r1: redaction rewrites visible text only. With id == addr == app the
    hidden host field stays `app`, so the Hosts forms round-trip to 303."""
    env = make(tmp_path, _doc([_host("app", "app", [APP])]))
    env.append("host_hold", "app", {"host": "app", "tag": "t1", "reason": "x"})
    c = app_client(env, tmp_path)
    forms = _forms(c.call("GET", "/hosts")["body"])
    assert [f["action"] for f in forms] == ["/act/pause_set", "/act/hold_release"]
    for f in forms:
        assert f["fields"]["host"] == "app"
        r = c.call(
            "POST", f["action"], {**f["fields"], "for": "1h", "by": "alex-example", "reason": "x"}
        )
        assert r["status"] == 303, r["body"]


def test_config_pause_row_says_edit_the_config(tmp_path):
    """0045, 0069 r1: a live config pause shows 'edit the config to lift it early' and no form."""
    h = _host("web1", "192.0.2.10", [APP])
    h["paused_until"] = "2026-11-29T00:00:00+00:00"
    env = make(tmp_path, _doc([h]))
    _, body = render(env, page_home.render)
    assert "edit the config to lift it early" in body
    assert "pause_release" not in _names(body)


def test_ack_form_needs_a_valid_tag(tmp_path):
    """0043: a tag that fails TAG_RE gets the CLI text only, never a form that would 400."""
    out = page_home._needs_human(
        [{"host": "web1", "tag": "bad tag!", "outcome": "failed", "at": "t"}], "tok", {"web1"}
    )
    assert "<form" not in out and "needs-human ack" in out


def test_ack_form_skipped_when_tag_would_be_redacted(tmp_path):
    """0068 r7, 0069 r1: a tag equal to web2's address gets no form (redaction would change
    it, so the form would post another tag); the CLI text still shows."""
    tag = "192.0.2.20"
    doc = _doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.20", [APP])])
    env = make(tmp_path, doc)
    env.append("change_pip", "web1", {"outcome": "failed", "all_checks_ran": True, "tag": tag})
    body = app_client(env, tmp_path).call("GET", "/")["body"]  # redaction on, as served
    assert "needs-human ack" in body and "needs_human_ack" not in _names(body)
    out = page_home._needs_human(
        [{"host": "web1", "tag": "t1", "outcome": "failed", "at": "t"}], "tok", {"web1"}
    )
    assert "<form" in out


def _add(env, *args) -> int:
    s = env.store()
    try:
        return s.add_proposal(*args)
    finally:
        s.close()


def test_proposal_forms_carry_token_and_version(tmp_path):
    """decision 0070 r3 r4, 0069 r1 r4: `/proposals` has ONE form: an unticked checkbox
    `p<id>` (value "1") per open proposal, the live version as `base_version`, the csrf token,
    back, required by/reason, and two buttons posting to their own action by `formaction`.
    `/hosts/<id>` has the same form for that host's proposals only. No label promises that
    approve will succeed (a ready proposal can still be refused)."""
    env = make(tmp_path)
    a = _add(env, "inventory", "web1", "hosts[web1].os", "debian13", {"base_version": 1})
    b = _add(env, "inventory", "web2", "hosts[web2].os", "debian13", {"base_version": 1})
    _, body = render(env, page_proposals.render)
    (f,) = _forms(body)
    assert f["action"] == "/act/proposals_approve"
    assert f["buttons"] == [None, "/act/proposals_approve", "/act/proposals_reject"]
    want = {"base_version": "1", "csrf": "tok", "back": "/proposals", f"p{a}": "1", f"p{b}": "1"}
    assert want.items() <= f["fields"].items()
    boxes = [x for t, x in f["attrs"] if x.get("type") == "checkbox"]
    assert [x["name"] for x in boxes] == [f"p{a}", f"p{b}"]
    assert all("checked" not in x for x in boxes)
    attrs = {x["name"]: x for t, x in f["attrs"] if t == "input"}
    for n in ("by", "reason"):
        assert "required" in attrs[n] and "value" not in attrs[n]
    assert "will approve" not in body.lower() and "<script" not in body.lower()
    _, one = render(env, page_hosts.render_one, {"id": "web1"})
    (pf,) = [x for x in _forms(one) if x["action"] == "/act/proposals_approve"]
    assert pf["fields"]["back"] == "/hosts/web1" and f"p{a}" in pf["fields"]
    assert f"p{b}" not in pf["fields"]
    (tmp_path / "z").mkdir()
    _, none = render(make(tmp_path / "z"), page_proposals.render)
    assert _forms(none) == []


def test_sign_off_form_rules(tmp_path):
    """decision 0070 r7: the sign-off form shows only for a configured host whose `approved`
    is false and that has no open proposal on `hosts[<id>].approved`."""
    h2 = _host("web2", "192.0.2.11", [APP])
    h2["approved"] = False
    env = make(tmp_path, _doc([_host("web1", "192.0.2.10", [APP]), h2]))
    _, one = render(env, page_hosts.render_one, {"id": "web2"})
    (f,) = [x for x in _forms(one) if x["action"] == "/act/sign_off"]
    assert f["fields"]["host"] == "web2" and f["fields"]["back"] == "/hosts/web2"
    _, one = render(env, page_hosts.render_one, {"id": "web1"})
    assert "sign_off" not in _names(one)
    _add(env, "person", "web2", "hosts[web2].approved", True, {"base_version": 1})
    _, one = render(env, page_hosts.render_one, {"id": "web2"})
    assert "sign_off" not in _names(one)
    _, lst = render(env, page_hosts.render_list)
    assert "sign_off" not in _names(lst)


def test_enter_never_submits_a_proposals_form(tmp_path):
    """decision 0070 r5 r6, 0069 r1 (final review I1): HTML implicit submission (Enter in by or
    why) uses the form's FIRST submit button; in each proposals form (/proposals and
    /hosts/<id>) that is a disabled, hidden button, so Enter neither approves nor rejects. The
    real buttons follow it and stay enabled."""
    env = make(tmp_path)
    _add(env, "inventory", "web1", "hosts[web1].os", "debian13", {"base_version": 1})
    _, page = render(env, page_proposals.render)
    _, one = render(env, page_hosts.render_one, {"id": "web1"})
    for body in (page, one):
        (f,) = [x for x in _forms(body) if x["action"] == "/act/proposals_approve"]
        first, *real = f["button_attrs"]
        assert first.get("type") == "submit" and "disabled" in first and "hidden" in first
        assert "formaction" not in first
        assert [b["formaction"] for b in real] == [
            "/act/proposals_approve",
            "/act/proposals_reject",
        ]
        assert all("disabled" not in b for b in real)
