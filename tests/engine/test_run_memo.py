# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""0004 (amended 2026-12-22): a run downloads a registry document once; the next run asks again,
and a change starts with an empty memo."""

from tests.engine.test_run import APP, OTHER, _doc, _host, _simple, mk  # noqa: F401


def test_two_trees_with_the_same_package_fetch_it_once_per_run(mk):  # noqa: F811
    env = mk(_doc(hosts=[_host("web1", "192.0.2.10", [APP, OTHER])]))
    _simple(env)
    _simple(env, tree=OTHER)
    fetchers = []
    real = env._change

    def change(lane, runner, cfg, host, tree, row, fetcher, *a, **kw):
        fetchers.append(fetcher)
        return real(lane, runner, cfg, host, tree, row, fetcher, *a, **kw)

    report = env.run(change=change)
    assert len(report.rows) == 2 and env.fetcher.calls == ["https://pypi.org/pypi/examplepkg/json"]
    assert fetchers and all(f.inner is env.fetcher and f.kept == {} for f in fetchers)
    env.run()
    assert len(env.fetcher.calls) == 2
