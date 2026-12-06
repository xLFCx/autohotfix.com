# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Hostname addresses never rewrite ids, links or commands; single-label names are redacted in
free text only; the state dir is kept when a tree lives under it (decision 0068 r7, N1 and N2).
A redaction can never make a page read as something it is not (decision 0021)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from autohotfix.board import _act, page_home
from autohotfix.board import html as board_html
from autohotfix.board._redact import build, paths_only
from autohotfix.state.holds import HOLD
from tests.board._pages_env import APP, app_client, make
from tests.engine.test_run import _doc, _host
from tests.test_cli_explain import _row, _summary

SSH = "ssh: connect to host app port 22: refused"
ODD = 'user@app: "app" (app) app,x /srv/app app-web1 apps myapp'


def _cfg(*pairs, hyp=(), trees=()):
    hosts = tuple(
        SimpleNamespace(id=i, addr=a, trees=tuple(SimpleNamespace(path=t) for t in trees))
        for i, a in pairs
    )
    return SimpleNamespace(hosts=hosts, hypervisors=tuple(hyp))


def _ctx(state="/var/lib/autohotfix/state.db"):
    return SimpleNamespace(
        config_dir="/etc/autohotfix", secrets_dir="/etc/autohotfix/secrets", state=Path(state)
    )


def test_single_label_addr_only_in_free_text():
    """0068 r7 N1: with addr `app` (web2), free text loses `app` at @ : quote bracket comma
    and space edges; `/srv/app`, `app-web1`, `apps`, `myapp` stay. The default redactor (ids,
    packages, links, commands) never touches a single-label name, so `app` as an id stays."""
    r = build(_cfg(("web1", "192.0.2.10"), ("web2", "app")), _ctx())
    w = "<address of web2>"
    assert r.free(SSH) == f"ssh: connect to host {w} port 22: refused"
    assert r.free(ODD) == f'user@{w}: "{w}" ({w}) {w},x /srv/app app-web1 apps myapp'
    assert r.free("app") == w and r.free("APP") == w  # start and end are edges
    for keep in (SSH, ODD, "app", "--host app", "/hosts/app"):
        assert r.default(keep) == keep
    assert r(SSH) == SSH  # calling it is the default one


def test_addr_equal_to_id_never_redacted():
    """0068 r7 N1 (op rule): an addr equal to a host or hypervisor id is never redacted, in
    either redactor, dotted or not: that id is on the page anyway."""
    hyp = SimpleNamespace(id="pve1", addr="pve1", url=None)
    pairs = (("app", "app"), ("app.example.com", "app.example.com"), ("web2", "192.0.2.11"))
    r = build(_cfg(*pairs, hyp=[hyp]), _ctx())
    text = "host app, app.example.com and pve1 at 192.0.2.11"
    assert (
        r.default(text)
        == r.free(text)
        == ("host app, app.example.com and pve1 at <address of web2>")
    )


def test_ip_literals_keep_their_edges_in_both_redactors():
    """0068 r7: 192.0.2.1 never inside 192.0.2.10 (plan 12), IPv6 at word edges, both modes."""
    r = build(_cfg(("web1", "192.0.2.10"), ("web2", "192.0.2.1"), ("web3", "2001:db8::5"),
                   ("web4", "2001:db8::50")), _ctx())  # fmt: skip
    for f in (r.default, r.free):
        assert f("192.0.2.10,192.0.2.1. 192.0.2.100") == (
            "<address of web1>,<address of web2>. 192.0.2.100"
        )
        assert f("[2001:db8::5]:22 2001:db8::50 2001:db8::5a") == (
            "[<address of web3>]:22 <address of web4> 2001:db8::5a"
        )


def test_state_dir_kept_when_a_tree_lives_under_it():
    """0068 r7 N2: state /srv/state.db and a tree /srv/site: /srv/site stays, the state file
    goes. Without that tree, or before the config is read, the directory goes too."""
    text = "/srv/site and /srv/state.db in /srv"
    kept = build(_cfg(("web1", "192.0.2.10"), trees=["/srv/site"]), _ctx("/srv/state.db"))
    assert kept.free(text) == kept.default(text) == "/srv/site and <state> in /srv"
    gone = build(_cfg(("web1", "192.0.2.10"), trees=["/srvx/site"]), _ctx("/srv/state.db"))
    assert gone(text) == "<state-dir>/site and <state> in <state-dir>"
    assert paths_only(_ctx("/srv/state.db"))(text) == "<state-dir>/site and <state> in <state-dir>"


def test_a_label_is_never_rewritten_again():
    """0068 r7: an addr that is a word of a label (`state`, `address`) leaves labels alone,
    so redacting twice (the _act message, then the page) is the same as once."""
    r = build(_cfg(("web1", "state"), ("web2", "address")), _ctx("/var/x/state.db"))
    once = r.free("state at /var/x/state.db, address <address of web1>")
    assert once == "<address of web1> at <state>, <address of web2> <address of web1>"
    assert r.free(once) == once


def test_free_marker_escapes_once_and_cannot_skip_escaping():
    """0068 r7: a Free cell is redacted with the free redactor and escaped exactly once; it
    has no str(), so it cannot reach HTML unescaped."""
    r = build(_cfg(("web2", "app")), _ctx())
    with board_html.redacting(r):
        out = board_html.table(["why", "package"], [[board_html.Free("<b> app"), "app"]])
        assert "<td>&lt;b&gt; &lt;address of web2&gt;</td><td>app</td>" in out
        assert board_html.esc(board_html.Free("app")) == board_html.free("app")
    with pytest.raises(TypeError):
        f"{board_html.Free('app')}"
    with pytest.raises(TypeError):
        "".join([board_html.Free("app")])  # type: ignore[list-item]


def _get(c, path):
    r = c.call("GET", path)
    assert r["status"] == 200, (path, r["body"])
    return r["body"]


def test_id_equal_to_addr_pages_keep_ids_links_and_commands(tmp_path):
    """0068 r7 N1, 0021: with id == addr == `app`, Home, Hosts and /hosts/app show `app` in id
    cells, links and commands, and the why is shown as recorded (the id is on the page). The
    Hosts overview links the id; the commands and whys are on /hosts/app (0079 r6)."""
    env = make(tmp_path, _doc([_host("app", "app", [APP]), _host("web2", "192.0.2.11", [APP])]))
    _summary(env, [_row("app", "examplelib", "needs_you", SSH),
                   _row("app", "examplecore", "did_not_run", SSH)])  # fmt: skip
    c = app_client(env, tmp_path)
    home, hosts, one = _get(c, "/"), _get(c, "/hosts"), _get(c, "/hosts/app")
    for body in (home, hosts, one):
        assert "address of app" not in body and "192.0.2.11" not in body
    assert "<td>app</td>" in home and "--host app" in home and SSH in home
    assert 'href="/hosts/app">app</a>' in hosts and "--host app" not in hosts
    assert "<h1>Host app</h1>" in one and "--host app" in one and SSH in one


def test_single_label_addr_on_pages(tmp_path):
    """0068 r7 N1: addr `app` of web2 is redacted in whys, hold and run reasons and the action
    message, never in the package column or the host id."""
    env = make(tmp_path, _doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "app", [APP])]))
    env.append(HOLD, "web2", {"reason": "unreachable app"})
    _summary(env, [_row("web2", "app", "needs_you", f"{SSH} {ODD}")], reason="web2 at app: down")
    c = app_client(env, tmp_path)
    w = "&lt;address of web2&gt;"
    home = _get(c, "/")
    assert "<td>web2</td><td>/srv/exampleapp</td><td>app</td><td>needs_you</td>" in home
    assert (
        f"<td>ssh: connect to host {w} port 22: refused user@{w}: &quot;{w}&quot; ({w}) {w},x "
        "/srv/app app-web1 apps myapp</td>"
    ) in home
    assert f"unreachable {w}" in home and f"web2 at {w}: down" in home
    assert f"web2 at {w}: down" in _get(c, "/runs") and f"unreachable {w}" in _get(c, "/hosts/web2")


def test_action_message_uses_the_free_redactor(tmp_path, monkeypatch):
    """0068 r7 N1, 0069 r4: the one-shot action message is free text."""
    env = make(tmp_path, _doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "app", [APP])]))
    c = app_client(env, tmp_path)
    monkeypatch.setattr(_act, "_act", lambda ctx, *a: ("refused", "refused: user@app: x", None, []))
    csrf = c.ctx.sessions.get(c.cookies["ahf_session"]).csrf
    form = {"csrf": csrf, "by": "alex-example", "reason": "x", "back": "/"}
    assert c.call("POST", "/act/kill_set", form)["status"] == 303
    assert "refused: user@&lt;address of web2&gt;: x" in _get(c, "/")


def test_only_emitted_labels_are_protected():
    """0068 r7 (fix round 1, I1): a recorded text shaped like a label keeps no address inside
    it; a real label of a configured id is never rewritten, and twice is the same as once."""
    pairs = (("web1", "192.0.2.10"), ("web2", "host.example.com"), ("web3", "2001:db8::5"))
    r = build(_cfg(*pairs), _ctx())
    for f in (r.default, r.free):
        text = "<address of 192.0.2.10> <address of host.example.com> <address of 2001:db8::5>"
        assert f(text) == (
            "<address of <address of web1>> <address of <address of web2>> "
            "<address of <address of web3>>"
        )
        assert f("<address of web2> at host.example.com") == (
            "<address of web2> at <address of web2>"
        )
        assert f(f(text)) == f(text)


def test_state_file_siblings_always_redacted():
    """0068 r7 N2 (fix round 1, M2): the -wal, -shm and -journal files beside the state file
    are redacted even when the state dir is kept for a tree under it."""
    r = build(_cfg(("web1", "192.0.2.10"), trees=["/srv/site"]), _ctx("/srv/state.db"))
    text = "/srv/state.db-wal /srv/state.db-shm /srv/state.db-journal /srv/site"
    assert r.free(text) == r.default(text) == ("<state>-wal <state>-shm <state>-journal /srv/site")


def test_outcome_word_kept_when_an_addr_equals_it(tmp_path):
    """0068 r7, 0021 (fix round 1, M1): with addr `passed`, Home's last-run line keeps its
    time and outcome (only the reason is free text) and /hosts/<id> keeps the hold's since."""
    env = make(tmp_path, _doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "passed", [APP])]))
    env.append(HOLD, "web2", {"reason": "web2 passed out"})
    _summary(env, [_row("web1", "examplelib", "wait", "w")], reason="passed")
    c = app_client(env, tmp_path)
    w = "&lt;address of web2&gt;"
    home, hosts = _get(c, "/"), _get(c, "/hosts/web2")
    assert f": passed: {w}{page_home.ACTIVITY}</p>" in home
    assert f"<td>web2 {w} out</td><td>20" in hosts  # the since cell is shown as written


def _linked(tmp_path):
    base = tmp_path.resolve()
    (base / "real").mkdir()
    (base / "link").symlink_to(base / "real")
    return base


def test_state_dir_kept_when_tree_under_it_through_a_symlink(tmp_path):
    """0068 r7 N2: state at real/state.db and a tree at link/site, link -> real: the tree
    lies under the state dir once resolved, so its resolved path stays and the state file
    is still redacted, written and resolved."""
    base = _linked(tmp_path)
    state = base / "real" / "state.db"
    r = build(_cfg(("web1", "192.0.2.10"), trees=[str(base / "link" / "site")]), _ctx(str(state)))
    text = f"{base}/real/site and {state} and {base}/link/site"
    assert r.free(text) == r.default(text) == f"{base}/real/site and <state> and {base}/link/site"
    # the same, with the state file written through the link
    via = base / "link" / "state.db"
    r = build(_cfg(("web1", "192.0.2.10"), trees=[str(base / "real" / "site")]), _ctx(str(via)))
    text = f"{via} {state} {base}/real/site"
    assert r.default(text) == f"<state> <state> {base}/real/site"


def test_state_file_through_symlink_redacted(tmp_path):
    """0068 r7 N2: a state file written through a symlink is redacted in both forms, with its
    siblings; with no tree under it the state dir goes in both forms too."""
    base = _linked(tmp_path)
    via, real = base / "link" / "state.db", base / "real" / "state.db"
    r = build(_cfg(("web1", "192.0.2.10")), _ctx(str(via)))
    text = f"{via} {real}-wal {via}-shm {base}/link {base}/real"
    assert r.default(text) == "<state> <state>-wal <state>-shm <state-dir> <state-dir>"


def test_resolve_runtimeerror_keeps_the_written_form(monkeypatch):
    """0068 r7: Path.resolve raises RuntimeError on a symlink loop (Python 3.12); the written
    form stays and the page still builds, for a tree path and for a config path."""
    real = Path.resolve

    def loop(self, *a, **k):
        if str(self) in ("/srv/site", "/etc/autohotfix"):
            raise RuntimeError(f"Symlink loop from {self}")
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "resolve", loop)
    r = build(_cfg(("web1", "192.0.2.10"), trees=["/srv/site"]), _ctx("/srv/state.db"))
    text = "/srv/site and /srv/state.db in /srv and /etc/autohotfix/x"
    assert r.free(text) == "/srv/site and <state> in /srv and <config-dir>/x"


def test_build_takes_proposal_addresses():
    """decision 0070 r2: a whole `hosts[<id>]` proposal's `addr` and a `hypervisors[<id>]`
    proposal's `addr`, `url` and url host map to `<address of <id>>` before the config knows
    the id; sub-paths, odd values and an addr equal to an id are not taken."""
    P = SimpleNamespace
    props = [
        P(path="hosts[web2]", value={"id": "web2", "addr": "192.0.2.20"}),
        P(
            path="hypervisors[lab2]",
            value={"id": "lab2", "url": "https://pve9.example:8006", "addr": "192.0.2.30"},
        ),
        P(path="hosts[web1].addr", value="192.0.2.40"),
        P(path="hosts[web3]", value=["192.0.2.50"]),
        P(path="hosts[web4]", value={"addr": "web1"}),
        P(path="hosts[", value={"addr": "192.0.2.60"}),
    ]
    r = build(_cfg(("web1", "192.0.2.10")), _ctx(), props)
    text = "192.0.2.20 192.0.2.30 https://pve9.example:8006 pve9.example 192.0.2.40 192.0.2.50"
    assert r.free(text) == (
        "<address of web2> <address of lab2> <address of lab2> <address of lab2> "
        "192.0.2.40 192.0.2.50"
    )
    assert r.free("web1 192.0.2.60") == "web1 192.0.2.60"
    assert build(_cfg(("web1", "192.0.2.10")), _ctx())("192.0.2.20") == "192.0.2.20"


def test_proposal_id_never_filters_a_config_address():
    """decision 0070 r2, fix round 1 I2: a proposal id equal to web1's address filters only
    proposal-derived addresses; the config's 192.0.2.10 stays redacted."""
    P = SimpleNamespace
    props = [P(path="hypervisors[192.0.2.10]", value={"id": "192.0.2.10", "addr": "192.0.2.30"})]
    r = build(_cfg(("web1", "192.0.2.10")), _ctx(), props)
    assert r.free("192.0.2.10 192.0.2.30") == "<address of web1> <address of 192.0.2.10>"


def test_import_evidence_addr_redacted():
    """decision 0070 r2 r6 (plan 15 note 2): an import's `hosts[<id>]` proposal records the
    address in its evidence too, and `undo.from_proposal` prefers that one; it is redacted as
    `<address of <id>>` even when it differs from the value's addr. Other paths are not."""
    P = SimpleNamespace
    props = [
        P(path="hosts[web2]", value={"addr": "192.0.2.20"}, evidence={"addr": "192.0.2.21"}),
        P(path="hosts[web3]", value=None, evidence={"addr": "192.0.2.31"}),
        P(path="hosts[web1].os", value="x", evidence={"addr": "192.0.2.40"}),
    ]
    r = build(_cfg(("web1", "192.0.2.10")), _ctx(), props)
    assert r.free("192.0.2.20 192.0.2.21 192.0.2.31 192.0.2.40") == (
        "<address of web2> <address of web2> <address of web3> 192.0.2.40"
    )
