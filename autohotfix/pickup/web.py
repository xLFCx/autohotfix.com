# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Web servers in front of a tree: configtest, then graceful reload, then every vhost's
health (decision 0017: Apache/nginx are never reloaded on a failed configtest).

``plan_web`` is pure: it splits each operator command ONCE into a fixed argv (decision 0043;
an unsplittable or empty command is a PickupRefused) and keeps the web entries with a vhost
for the tree. The web server is the tree's pickup (``reload_needed``) only when the tree has
no units of its own; otherwise only its vhosts are checked.

Every command runs as the SSH user. A configtest that could not run (unreachable, a runner
timeout, output past the cap, not found/not executable) is never a pass (decision 0021).
``run_web`` never raises; it is public so the apt plan can reuse it for a web server upgrade.
"""

from __future__ import annotations

import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass

from autohotfix.config.model import Health, Host, Tree
from autohotfix.lanes.result import Step
from autohotfix.pickup.probe import check_health
from autohotfix.pickup.run import PickupRefused, PickupResult
from autohotfix.target.runner import Runner, TargetUnreachable

_TIMEOUT = 60.0
_DETAIL_MAX = 200
_NO_RUN = (126, 127)  # not executable, not found: no verdict on the config


@dataclass(frozen=True)
class WebPlan:
    server: str
    configtest: tuple[str, ...]
    reload: tuple[str, ...]
    health: tuple[Health, ...]
    reload_needed: bool


def _argv(unit: str, what: str, text: str) -> tuple[str, ...]:
    try:
        argv = tuple(shlex.split(text))
    except ValueError as e:
        raise PickupRefused(unit, f"{what} does not split: {e}") from e
    if not argv:
        raise PickupRefused(unit, f"{what} is empty")
    return argv


def plan_web(host: Host, tree: Tree) -> tuple[WebPlan, ...]:
    """One plan per ``web`` entry (config order) with a vhost whose tree is ``tree``. Pure;
    raises PickupRefused."""
    out: list[WebPlan] = []
    for w in host.web:
        health = tuple(Health(v.health, 200) for v in w.vhosts if v.tree == tree.path)
        if not health:
            continue
        unit = f"web:{w.server}"
        out.append(
            WebPlan(
                w.server,
                _argv(unit, "configtest", w.configtest),
                _argv(unit, "reload", w.reload),
                health,
                not tree.units,
            )
        )
    return tuple(out)


def run_configtest(runner: Runner, plan: WebPlan) -> tuple[Step, bool]:
    """Returns (step, ran). ran=False: no verdict on the config. rc != 0 is a verdict: the
    detail holds the first 200 chars of the output. Never raises."""
    try:
        res = runner.run(list(plan.configtest), timeout=_TIMEOUT)
    except TargetUnreachable:
        return Step("configtest", False, "could not run: unreachable"), False
    except Exception as e:  # noqa: BLE001 - never raise; no verdict
        return Step("configtest", False, f"could not run: {type(e).__name__}"), False
    if res.timed_out:
        return Step("configtest", False, "could not run: timed out"), False
    if res.overflow:
        return Step("configtest", False, "could not run: output larger than the cap"), False
    if res.rc in _NO_RUN:
        return Step("configtest", False, f"could not run: rc {res.rc}"), False
    if res.rc != 0:
        text = (res.stderr + b"\n" + res.stdout).decode("utf-8", "replace").strip()
        return Step("configtest", False, f"rc {res.rc}: {text[:_DETAIL_MAX]}"), True
    return Step("configtest", True, "rc 0"), True


def configtest_ok(runner: Runner, plan: WebPlan) -> Step:
    """The configtest as the SSH user; see ``run_configtest`` for whether it ran."""
    return run_configtest(runner, plan)[0]


def _reload(runner: Runner, plan: WebPlan) -> Step:
    try:
        res = runner.run(list(plan.reload), timeout=_TIMEOUT)
    except TargetUnreachable:
        return Step("reload", False, "unreachable: may have partly run")
    if res.timed_out:
        return Step("reload", False, "timed out: may have partly run")
    if res.rc != 0:
        err = res.stderr.decode("utf-8", "replace").strip()[:_DETAIL_MAX]
        return Step("reload", False, f"rc {res.rc}: {err}" if err else f"rc {res.rc}")
    return Step("reload", True, "rc 0")


def run_web(
    runner: Runner,
    plan: WebPlan,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> PickupResult:
    """When ``reload_needed``: configtest (not ok: nothing is reloaded, acted False), then
    the reload (from here on acted True). Then every health URL. Never raises.

    - configtest rc != 0: ok False, acted False, all_checks_ran True.
    - configtest could not run: ok False, acted False, all_checks_ran False.
    - reload not clean: ok False, acted True, all_checks_ran False (health not run).
    - a health check that could not run: all_checks_ran False."""
    unit = f"web:{plan.server}"
    steps: list[Step] = []
    acted = False
    try:
        if plan.reload_needed:
            step, ran = run_configtest(runner, plan)
            steps.append(step)
            if not step.ok:
                return PickupResult(unit, False, ran, False, tuple(steps))
            acted = True
            step = _reload(runner, plan)
            steps.append(step)
            if not step.ok:
                return PickupResult(unit, False, False, True, tuple(steps))
        ran = True
        for h in plan.health:
            step, h_ran = check_health(runner, h, sleep=sleep, clock=clock)
            ran = ran and h_ran
            steps.append(step)
    except Exception as e:  # noqa: BLE001 - never raise; report did-not-run
        steps.append(Step("web", False, f"unexpected error: {type(e).__name__}"))
        return PickupResult(unit, False, False, acted, tuple(steps))
    return PickupResult(unit, all(s.ok for s in steps) and ran, ran, acted, tuple(steps))
