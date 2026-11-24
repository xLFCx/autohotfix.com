# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Web servers: configtest, then graceful reload, then every vhost's health (decisions 0017,
0021, 0043). FakeRunner-scripted; nothing sleeps for real."""

from __future__ import annotations

from dataclasses import replace

import pytest

from autohotfix.config.model import Apt, Health, Host, Tree, Vhost, Web, Windows
from autohotfix.pickup.run import PickupRefused
from autohotfix.pickup.web import WebPlan, configtest_ok, plan_web, run_web
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

TREE = "/srv/exampleapp"
OTHER = "/srv/othertool"
URL = "http://www.example.test/healthz"
URL2 = "http://shop.example.test/healthz"
CONFIGTEST = ["/usr/sbin/apachectl", "-t"]
RELOAD = ["/usr/sbin/apachectl", "-k", "graceful"]
HEALTH_TRIES = 31  # 30 s deadline, 1 s apart (check_health)
H = Health(URL, 200)


def ok(out: str = "", rc: int = 0, err: str = "") -> Result:
    return Result(rc, out.encode(), err.encode())


def curl(code="200", url=URL):
    argv = ["curl", "-sS", "-g", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5"]
    return ([*argv, "--", url], None, ok(code))


class Clock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def mk_host(web=None, units=()):
    web = (
        (
            Web(
                "apache",
                "/usr/sbin/apachectl -t",
                "/usr/sbin/apachectl -k graceful",
                (Vhost("www.example.test", URL, TREE),),
            ),
        )
        if web is None
        else tuple(web)
    )
    tree = Tree(TREE, "pip", "appowner", tuple(units), "requirements.txt", True)
    host = Host(
        "web1", "192.0.2.20", "autohotfix", True, "debian12", True, None,
        Windows((), (), "UTC"), "never", None, None, Apt(False, (), ()), (tree,), (), web, False,
    )  # fmt: skip
    return host, tree


def plan(reload_needed=True, health=(H,)):
    return WebPlan("apache", tuple(CONFIGTEST), tuple(RELOAD), health, reload_needed)


def go(script, p):
    r = FakeRunner(script)
    c = Clock()
    res = run_web(r, p, sleep=c.sleep, clock=c.now)
    r.assert_done()
    return res, r


# ------------------------------------------------------------------ plan_web


def test_plan_web_covers_the_trees_vhosts_with_expect_200_and_split_argv():
    """decision 0043: every command is split once into a fixed argv; the operator configures
    the final health URL, so each vhost's URL is expected to answer 200."""
    web = Web(
        "apache",
        "/usr/sbin/apachectl -t",
        "/usr/sbin/apachectl -k graceful",
        (
            Vhost("www.example.test", URL, TREE),
            Vhost("tools.example.test", "http://tools.example.test/", OTHER),
            Vhost("shop.example.test", URL2, TREE),
        ),
    )
    nginx = Web(
        "nginx", "nginx -t", "nginx -s reload", (Vhost("x", "http://x.example.test/", None),)
    )
    host, tree = mk_host([web, nginx])
    (p,) = plan_web(host, tree)
    assert p == WebPlan(
        "apache", tuple(CONFIGTEST), tuple(RELOAD), (Health(URL, 200), Health(URL2, 200)), True
    )


def test_plan_web_keeps_config_order_and_skips_webs_without_a_vhost_for_the_tree():
    a = Web("apache", "apachectl -t", "apachectl -k graceful", (Vhost("a", URL, TREE),))
    b = Web("nginx", "nginx -t", "nginx -s reload", (Vhost("b", URL2, TREE),))
    c = Web("nginx", "nginx -t", "nginx -s reload", (Vhost("c", URL2, OTHER),))
    host, tree = mk_host([c, a, b])
    assert [p.server for p in plan_web(host, tree)] == ["apache", "nginx"]


def test_plan_web_reload_needed_only_when_the_tree_has_no_units():
    """A tree with units is served by its own units; the web server only proxies it."""
    host, tree = mk_host(units=("exampleapp.service",))
    (p,) = plan_web(host, tree)
    assert p.reload_needed is False
    host, tree = mk_host()
    (p,) = plan_web(host, tree)
    assert p.reload_needed is True


@pytest.mark.parametrize("field", ["configtest", "reload"])
@pytest.mark.parametrize("text", ["apachectl 'unterminated", "   "])
def test_plan_web_unsplittable_or_empty_command_is_refused(field, text):
    """decision 0043: an operator command that does not split is a refusal, never a shell."""
    good = Web("apache", "apachectl -t", "apachectl -k graceful", (Vhost("a", URL, TREE),))
    host, tree = mk_host([replace(good, **{field: text})])
    with pytest.raises(PickupRefused) as ei:
        plan_web(host, tree)
    assert ei.value.unit == "web:apache" and field in ei.value.reason


# ------------------------------------------------------------------ run_web


def test_configtest_fails_no_reload_call_at_all():
    """decision 0017: Apache/nginx are never reloaded on a failed configtest. Determined: all
    checks ran; nothing acted; the detail holds the first 200 chars of the output."""
    msg = "AH00526: Syntax error on line 12 of /etc/apache2/sites-enabled/x.conf: " + "y" * 300
    res, r = go([(CONFIGTEST, None, ok(rc=1, err=msg))], plan())
    assert res.unit == "web:apache"
    assert not res.ok and res.acted is False and res.all_checks_ran is True
    assert [c.argv for c in r.calls] == [CONFIGTEST]
    (step,) = res.steps
    assert step.name == "configtest" and not step.ok
    assert msg[:200] in step.detail and msg[:201] not in step.detail


def test_configtest_passes_reload_health_200_is_ok():
    res, r = go(
        [(CONFIGTEST, None, ok(err="Syntax OK")), (RELOAD, None, ok()), curl("200")], plan()
    )
    assert res.ok and res.acted and res.all_checks_ran
    assert [s.name for s in res.steps] == ["configtest", "reload", "health"]
    assert all(c.as_user is None for c in r.calls)  # web commands run as the SSH user


def test_tree_with_units_no_configtest_no_reload_health_only():
    res, r = go([curl("200")], plan(reload_needed=False))
    assert res.ok and res.acted is False and res.all_checks_ran
    assert [c.argv[0] for c in r.calls] == ["curl"]


@pytest.mark.parametrize(
    "outcome",
    [
        TargetUnreachable("web1", "ssh 255"),
        Result(124, b"", b"", timed_out=True),
        Result(0, b"", b"x", overflow=True),
        Result(127, b"", b"apachectl: not found"),
    ],
    ids=["unreachable", "timeout", "overflow", "not-found"],
)
def test_configtest_that_could_not_run_is_not_ok_no_reload_not_all_ran(outcome):
    """Controller ruling 5, decision 0021: a configtest that could not run is never a pass,
    and nothing is reloaded."""
    res, r = go([(CONFIGTEST, None, outcome)], plan())
    assert not res.ok and res.acted is False and res.all_checks_ran is False
    assert [c.argv for c in r.calls] == [CONFIGTEST]
    assert "could not run" in res.steps[0].detail


def test_reload_fails_is_acted_and_not_all_ran():
    res, _r = go([(CONFIGTEST, None, ok()), (RELOAD, None, ok(rc=1, err="no pid"))], plan())
    assert not res.ok and res.acted is True and res.all_checks_ran is False
    assert "rc 1" in res.steps[-1].detail


def test_reload_timeout_may_have_partly_run():
    res, _r = go(
        [(CONFIGTEST, None, ok()), (RELOAD, None, Result(124, b"", b"", timed_out=True))], plan()
    )
    assert not res.ok and res.acted is True and res.all_checks_ran is False
    assert "may have partly run" in res.steps[-1].detail


def test_health_fails_after_reload_is_not_ok_but_all_ran():
    res, _r = go(
        [(CONFIGTEST, None, ok()), (RELOAD, None, ok()), *[curl("503")] * HEALTH_TRIES], plan()
    )
    assert not res.ok and res.acted and res.all_checks_ran is True


def test_health_that_could_not_run_is_not_all_ran():
    """decision 0021: a health check that could not run is never a pass."""
    argv = curl()[0]
    res, _r = go([(argv, None, TargetUnreachable("web1", "ssh 255"))], plan(reload_needed=False))
    assert not res.ok and res.all_checks_ran is False


def test_every_health_url_is_checked():
    p = plan(reload_needed=False, health=(Health(URL, 200), Health(URL2, 200)))
    res, r = go([curl("200"), curl("200", URL2)], p)
    assert res.ok and [c.argv[-1] for c in r.calls] == [URL, URL2]


def test_run_web_never_raises():
    class Boom:
        def run(self, *a, **k):
            raise RuntimeError("kaboom")

    res = run_web(Boom(), plan(), sleep=lambda s: None, clock=lambda: 0.0)  # type: ignore[arg-type]
    assert not res.ok and res.all_checks_ran is False and res.acted is False


def test_configtest_ok_returns_the_step():
    r = FakeRunner([(CONFIGTEST, None, ok(rc=1, err="bad"))])
    step = configtest_ok(r, plan())
    assert step.name == "configtest" and not step.ok and "bad" in step.detail
