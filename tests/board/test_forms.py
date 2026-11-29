# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The action forms on Home and Hosts (decision 0069 r1, spec 8; pages of 0068 r2, r3)."""

from __future__ import annotations

import re
from html.parser import HTMLParser

from autohotfix.board import html, page_home, page_hosts
from autohotfix.state.controls import KILL_SET, PAUSE
from tests.board._pages_env import app_client, make, render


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
    assert forms[0]["options"] == ["1h", "4h", "24h", "7d"]
    assert forms[0]["fields"]["back"] == "/hosts"
    attrs = {a["name"]: a for t, a in forms[0]["attrs"] if t == "input"}
    for n in ("by", "reason"):
        assert "required" in attrs[n] and attrs[n]["maxlength"] == "200"
        assert attrs[n]["autocomplete"] == "off" and "value" not in attrs[n]
    _, one = render(env, page_hosts.render_one, {"id": "web2"})
    (f,) = _forms(one)
    assert f["fields"]["back"] == "/hosts/web2" and f["fields"]["host"] == "web2"


def test_hosts_release_forms_follow_state(tmp_path):
    """0069 r1: a ledger pause swaps the pause form for a release form; a hold adds its release."""
    env = make(tmp_path)
    _seed(env)
    _, one = render(env, page_hosts.render_one, {"id": "web2"})
    assert _names(one) == ["pause_release"]
    _, one = render(env, page_hosts.render_one, {"id": "web1"})
    assert _names(one) == ["pause_set", "hold_release"]


def test_config_pause_has_no_release_form(tmp_path):
    """0069 r1, 0045: a config pause keeps its text and gets no release form (it would refuse)."""
    # a config-source row, as the Held data would carry it (the live config pause path
    # is the same `source` field that pause_list reads)
    held = {"kill_switch": None, "breaker": None, "holds": [],
            "pauses": [{"host": "web1", "source": "config", "by": None, "reason": None,
                        "until": "2026-11-29T00:00:00+00:00"}]}  # fmt: skip
    out = page_home._held(held, "tok")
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
        assert "<script" not in body.lower() and " on" not in re.sub(r'"[^"]*"', "", body)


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
