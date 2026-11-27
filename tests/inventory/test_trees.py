# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Tree finder and unit importers (decision 0054 r1, r2, r3)."""

from autohotfix.inventory.trees import FIND, FoundTree, find, importers
from autohotfix.inventory.units import ServiceFacts
from autohotfix.target.runner import FakeRunner, Result

STAT = ["stat", "-c", "%U", "--"]


def _ok(out: bytes | str, err: bytes = b"", rc: int = 0):
    return Result(rc, out if isinstance(out, bytes) else out.encode(), err, False, False)


def _nul(*paths: str) -> bytes:
    return b"".join(p.encode() + b"\0" for p in paths)


FIXTURE = _nul(
    "/srv/app/venv/pyvenv.cfg", "/srv/app/requirements.txt",
    "/srv/site/package.json", "/srv/site/package-lock.json",
    "/srv/tool/venv/pyvenv.cfg", "/srv/tool/requirements.txt",
    "/srv/novenv/.venv/pyvenv.cfg",
    "/srv/lockless/package.json",
)  # fmt: skip


def test_find_fixture_two_managed_two_not():
    r = FakeRunner(
        [
            (FIND, None, _ok(FIXTURE)),
            (
                [*STAT, "/srv/app/requirements.txt", "/srv/site/package.json",
                 "/srv/tool/requirements.txt"],
                None,
                _ok("appuser\nsiteuser\nroot\n"),
            ),
        ]
    )  # fmt: skip
    s = find(r)
    assert s.ok
    got = {t.path: t for t in s.data.trees}
    assert set(got) == {"/srv/tool", "/srv/app", "/srv/novenv", "/srv/site"}
    assert got["/srv/app"] == FoundTree("/srv/app", "pip", "appuser", "requirements.txt", True, "")
    assert got["/srv/site"] == FoundTree("/srv/site", "npm", "siteuser", "package.json", True, "")
    assert got["/srv/tool"].why == "not managed: root-owned tree" and not got["/srv/tool"].managed
    assert got["/srv/novenv"].why == "not managed: no requirements.txt"
    assert [t.path for t in s.data.trees if t.managed] == ["/srv/app", "/srv/site"]
    assert s.data.skipped == ()
    r.assert_done()


def test_find_argv_prunes_and_uses_print0():
    assert (
        FIND[0] == "find" and FIND[1] == "-H" and FIND[2:6] == ["/srv", "/opt", "/var/www", "/home"]
    )
    assert "-print0" in FIND and "-maxdepth" in FIND and FIND[FIND.index("-maxdepth") + 1] == "6"
    for name in ("node_modules", ".git", "site-packages"):
        assert name in FIND


def test_find_output_with_newline_in_path_refused():
    out = _nul("/srv/app/venv/pyvenv.cfg", "/srv/app/requirements.txt")
    out += b"/srv/evil\n/srv/x/package.json\0/srv/caf\xc3\xa9/requirements.txt\0"
    r = FakeRunner(
        [(FIND, None, _ok(out)), ([*STAT, "/srv/app/requirements.txt"], None, _ok("a\n"))]
    )
    s = find(r)
    assert s.ok and [t.path for t in s.data.trees] == ["/srv/app"]
    assert len(s.data.skipped) == 2 and "skipped" in s.why
    assert any("\\n" in x for x in s.data.skipped)
    r.assert_done()


def test_find_stat_line_count_mismatch_fails_section():
    r = FakeRunner(
        [(FIND, None, _ok(_nul("/srv/app/venv/pyvenv.cfg", "/srv/app/requirements.txt"))),
         ([*STAT, "/srv/app/requirements.txt"], None, _ok("a\nb\n"))]
    )  # fmt: skip
    s = find(r)
    assert not s.ok and s.data is None and "stat" in s.why


def test_find_failure_is_not_empty():
    s = find(FakeRunner([(FIND, None, _ok(b"", b"find: '/srv/x': Permission denied\n", 1))]))
    assert not s.ok and "find" in s.why


def test_find_tolerates_missing_roots_only():
    err = b"find: '/home': No such file or directory\n"
    s = find(FakeRunner([(FIND, None, _ok(b"", err, 1))]))
    assert s.ok and s.data.trees == ()


def test_find_tolerates_missing_roots_in_a_utf8_locale():
    """Lab (task 13): the runner sets LANG=C.UTF-8, so GNU find quotes with U+2018/U+2019."""
    err = "find: \u2018/var/www\u2019: No such file or directory\n".encode()
    s = find(FakeRunner([(FIND, None, _ok(b"", err, 1))]))
    assert s.ok and s.data.trees == ()
    odd = "find: \u2018/srv/sub\u2019: No such file or directory\n".encode()
    assert not find(FakeRunner([(FIND, None, _ok(b"", odd, 1))])).ok


def _svc(name, argv=(), workdir=None):
    return ServiceFacts(name, tuple(argv), workdir, None, 1, "active", "")


def _tree(path, kind="pip", managed=True):
    return FoundTree(path, kind, "svc", "m", managed, "")


def test_importer_by_execstart_venv_bin():
    svcs = (
        _svc("a.service", ["/srv/app/venv/bin/gunicorn", "x"]),
        _svc("b.service", ["/srv/app/.venv/bin/python"]),
        _svc("c.service", ["/srv/app2/venv/bin/python"]),
        _svc("d.service", ["/usr/bin/python3"], workdir="/srv/app"),
        _svc("e.service", ["/srv/app/venv/../../x/bin"]),
    )
    got = importers((_tree("/srv/app"),), svcs)
    assert got == {"/srv/app": ("a.service", "b.service")}


def test_importer_by_workdir_npm():
    svcs = (
        _svc("s.service", ["/usr/bin/node", "x"], workdir="/srv/site"),
        _svc("t.service", ["/usr/bin/npm"], workdir="/srv/site/sub/"),
        _svc("u.service", ["/usr/bin/node"], workdir="/srv/sitex"),
    )
    found = (_tree("/srv/site", "npm"), _tree("/srv/root", "npm", managed=False))
    assert importers(found, svcs) == {"/srv/site": ("s.service", "t.service")}


def test_find_follows_only_command_line_roots():
    assert FIND[1] == "-H"


def test_find_other_stderr_fails_even_with_missing_root():
    err = b"find: '/home': No such file or directory\nfind: '/srv/x': Permission denied\n"
    assert not find(FakeRunner([(FIND, None, _ok(b"", err, 1))])).ok
    odd = b"find: '/srv/sub': No such file or directory\n"
    assert not find(FakeRunner([(FIND, None, _ok(b"", odd, 1))])).ok


def test_unknown_owner_is_not_managed():
    r = FakeRunner(
        [(FIND, None, _ok(_nul("/srv/a/venv/pyvenv.cfg", "/srv/a/requirements.txt"))),
         ([*STAT, "/srv/a/requirements.txt"], None, _ok("UNKNOWN\n"))]
    )  # fmt: skip
    t = find(r).data.trees[0]
    assert not t.managed and "no user name" in t.why


def test_pip_and_npm_in_one_dir_reports_both_pip_kept():
    out = _nul("/srv/a/venv/pyvenv.cfg", "/srv/a/requirements.txt", "/srv/a/package.json",
               "/srv/a/package-lock.json")  # fmt: skip
    r = FakeRunner(
        [(FIND, None, _ok(out)),
         ([*STAT, "/srv/a/requirements.txt", "/srv/a/package.json"], None, _ok("u\nu\n"))]
    )  # fmt: skip
    ts = find(r).data.trees
    assert [(t.kind, t.managed) for t in ts] == [("npm", False), ("pip", True)]
    assert ts[0].why.startswith("not managed: also npm")


def test_importer_kind_specific_and_prefixes_stripped():
    svcs = (
        _svc("a.service", ["@/srv/app/venv/bin/python"]),
        _svc("b.service", ["-/srv/app/venv/bin/python"]),
        _svc("n.service", ["/usr/bin/node"], workdir="-/srv/site"),
        _svc("m.service", ["/usr/bin/node"], workdir="!!/srv/site"),
        _svc("p.service", ["/usr/bin/python3"], workdir="/srv/app"),  # pip: workdir ignored
        _svc("q.service", ["/srv/site/venv/bin/python"]),  # npm: venv ignored
    )
    found = (_tree("/srv/app"), _tree("/srv/site", "npm"))
    assert importers(found, svcs) == {
        "/srv/app": ("a.service", "b.service"),
        "/srv/site": ("m.service", "n.service"),
    }
