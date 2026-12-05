# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Decision 0002 (amended 2026-12-05, launch review B5): pip consults pypi.org only, and only
the exact file the dry run chose, a PyPI wheel with PyPI's published sha256, is installed.

The threat: a host's pip.conf (global, site or user) names an extra index. The age and yank
facts come from pypi.org, but pip resolved from every index, so a same-name package on the other
index could be the one installed.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import venv
from pathlib import Path

import pytest

from autohotfix.lanes._pipparse import parse_hashes
from autohotfix.lanes._snippets import METADATA_SNIPPET
from autohotfix.lanes.pip._artifact import _pypi_file, manifest_sources
from autohotfix.lanes.pip._consts import _PIP_ENV, _PIP_INDEX
from autohotfix.registry import FetchError
from autohotfix.registry.fetch import NotFound as NotFoundError
from autohotfix.registry.pypi import pypi_release
from tests.lanes.test_pip_lane import (
    BASE_INSTALLED,
    NEW_TEXT,
    NOT_BLOCKED,
    OLD_TEXT,
    OWNER,
    FakeFetcher,
    Script,
    fp,
    good_fetcher,
    meta_out,
    meta_sha,
    ok,
    pypi_body,
    run,
    step,
    url,
    wheel_sha,
    wheel_url,
)


def _report(u, sha):
    item = {
        "metadata": {"name": "examplepkg", "version": "1.2.3"},
        "download_info": {"url": u, "archive_info": {"hashes": {"sha256": sha}}},
    }
    return ok(json.dumps({"version": "1", "install": [item]}).encode())


def _refused(res, r):
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision is not None and res.decision.verdict == "refuse"
    assert res.install_sent is False
    assert not any(c.argv[0] == "cp" for c in r.calls)  # no backup: nothing written
    st = step(res, "artifact_check")
    assert st.ok is False and st.detail.startswith("artifact: ")
    return st


def test_dry_run_and_install_consult_pypi_only():
    res, r = run(Script())
    assert res.outcome == "passed"
    pips = [c.argv for c in r.calls if "pip" in c.argv and "install" in c.argv]
    assert len(pips) == 2  # the dry run and the install
    for argv in pips:
        assert argv[:2] == ["env", "PIP_CONFIG_FILE=/dev/null"]
        i = argv.index("--isolated")
        assert argv[i : i + 3] == ["--isolated", "--index-url", "https://pypi.org/simple/"]
        assert not any(a.startswith(("--extra-index-url", "--find-links", "-f")) for a in argv)
    inst = pips[1]
    # exactly the checked digest, in a hashes file the owner wrote and pip must honour
    assert inst[-3:] == ["--disable-pip-version-check", "-r", Script().c.hashes]
    assert "--require-hashes" in inst
    hashes = next(c for c in r.calls if c.argv == Script().c.tee_hashes())
    assert (
        hashes.input
        == f"examplepkg==1.2.3 --hash=sha256:{wheel_sha('examplepkg', '1.2.3')}\n".encode()
    )
    assert [c.argv for c in r.calls].count(Script().c.rm_hashes()) == 1
    assert step(res, "artifact_check").ok is True


@pytest.mark.parametrize(
    "u",
    [
        "https://evil.example/packages/examplepkg-1.2.3-py3-none-any.whl",
        "https://files.pythonhosted.org.evil.example/examplepkg-1.2.3-py3-none-any.whl",
        "http://files.pythonhosted.org/packages/ab/cd/examplepkg-1.2.3-py3-none-any.whl",
        "https://files.pythonhosted.org/packages/ab/cd/examplepkg-1.2.3.tar.gz",
        "https://files.pythonhosted.org/packages/x.whl?y=1.whl",
        "https://files.pythonhosted.org/packages/x.whl#sha256=00.whl",
        "https://files.pythonhosted.org/packages/a b.whl",
        "https://files.pythonhosted.org/packages/../../x.whl",
        "file:///tmp/examplepkg-1.2.3-py3-none-any.whl",
    ],
)
def test_a_file_from_anywhere_but_files_pythonhosted_is_refused(u):
    s = Script().result("plan", _report(u, wheel_sha("examplepkg", "1.2.3")))
    s.stop_after("fp_after_plan")
    res, r = run(s)
    st = _refused(res, r)
    assert "no files.pythonhosted.org wheel" in st.detail


def test_a_digest_pypi_does_not_list_is_refused():
    """The file is on files.pythonhosted.org but its sha256 is not one PyPI publishes for
    examplepkg 1.2.3 (another package's file, or a swapped one)."""
    s = Script().result("plan", _report(wheel_url("examplepkg", "1.2.3"), "a" * 64))
    s.stop_after("fp_after_plan")
    res, r = run(s)
    st = _refused(res, r)
    assert "not one PyPI lists" in st.detail


def test_pypi_listing_no_digest_is_refused():
    body = pypi_body("examplepkg", "1.2.3")
    del body["urls"][0]["digests"]
    s = Script().stop_after("fp_after_plan")
    f = good_fetcher()
    f.responses[url("examplepkg", "1.2.3")] = body
    res, r = run(s, fetcher=f)
    _refused(res, r)


def test_missing_hash_in_the_report_is_refused():
    item = {
        "metadata": {"name": "examplepkg", "version": "1.2.3"},
        "download_info": {"url": wheel_url("examplepkg", "1.2.3"), "archive_info": {}},
    }
    s = Script().result("plan", ok(json.dumps({"version": "1", "install": [item]}).encode()))
    s.stop_after("fp_after_plan")
    res, r = run(s)
    _refused(res, r)


@pytest.mark.parametrize(
    ("arch", "want"),
    [
        ({"hashes": {"sha256": "b" * 64}}, "b" * 64),
        ({"hash": "sha256=" + "c" * 64}, "c" * 64),
        ({"hashes": {"sha256": "B" * 64}}, None),
        ({"hashes": {"sha256": "b" * 63}}, None),
        ({"hash": "md5=" + "c" * 32}, None),
        ({"hashes": ["x"]}, None),
        ("nope", None),
    ],
)
def test_parse_hashes_takes_only_a_lowercase_sha256(arch, want):
    item = {"metadata": {"name": "Example_Pkg", "version": "1"}, "download_info": {"url": "u"}}
    item["download_info"]["archive_info"] = arch
    got = parse_hashes(json.dumps({"install": [item]}).encode())
    assert got == ({} if want is None else {"example-pkg": want})


def test_pypi_release_collects_every_files_digest():
    body = pypi_body("examplepkg", "1.2.3")
    body["urls"].append(
        {"upload_time_iso_8601": "2026-11-20T09:30:00Z", "digests": {"sha256": "d" * 64}}
    )
    body["urls"].append({"upload_time_iso_8601": "2026-11-20T09:30:00Z", "digests": "x"})
    info = pypi_release(FakeFetcher({url("examplepkg", "1.2.3"): body}), "examplepkg", "1.2.3")
    assert info.sha256 == frozenset({wheel_sha("examplepkg", "1.2.3"), "d" * 64})


def test_pypi_file_accepts_the_real_shape():
    assert _pypi_file(
        "https://files.pythonhosted.org/packages/b7/ce/149a00dd41f10bc29e5921b496af8b574d8413"
        "afcd5e30dfa0ed46c2cc5e/six-1.17.0-py2.py3-none-any.whl"
    )


def test_good_fetcher_still_passes_with_digests():
    """Positive control for the refusals above: the same script with PyPI's digest passes."""
    res, _ = run(Script(), fetcher=good_fetcher())
    assert res.outcome == "passed"


# ------------------------------------------------------- the real pip honours the prefix


@pytest.fixture(scope="module")
def real_venv(tmp_path_factory):
    d = tmp_path_factory.mktemp("pipvenv")
    venv.EnvBuilder(with_pip=True, symlinks=True).create(d)
    return d


def _indexes(py: Path, home: Path, prefix: list[str], flags: list[str], env_index=None) -> str:
    """pip's "Looking in indexes" line for a dry run, offline (pip prints it before any
    network use; the fetch itself fails fast)."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home)}
    if env_index is not None:
        env["PIP_EXTRA_INDEX_URL"] = env_index
    argv = [*prefix, str(py), "-I", "-m", "pip", "install", "--dry-run", "-v", *flags]
    argv += ["--retries", "0", "--timeout", "1", "--no-input", "--disable-pip-version-check"]
    out = subprocess.run(
        [*argv, "examplepkg-not-real==1.0"],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=120,
        check=False,
    )
    text = (out.stdout + out.stderr).decode("utf-8", "replace")
    lines = [ln for ln in text.splitlines() if ln.startswith("Looking in indexes:")]
    assert lines, text[-2000:]  # did-not-run must not read as clean
    return lines[0]


PYPI_ONLY = "Looking in indexes: https://pypi.org/simple/"


@pytest.mark.parametrize("source", ["site", "user", "env"])
def test_real_pip_ignores_a_planted_extra_index(real_venv, tmp_path, source):
    """Each place a host can name an extra index: the venv's (site) pip.conf, the owner's
    ~/.config/pip/pip.conf, a PIP_* variable. The global pip.conf is read in the
    same pass as the site one and skipped by the same PIP_CONFIG_FILE=/dev/null."""
    py = real_venv / "bin" / "python"
    site = real_venv / "pip.conf"
    home = tmp_path / "home"
    (home / ".config" / "pip").mkdir(parents=True)
    env_index = None
    evil = f"http://127.0.0.1:9/{source}-evil/simple"
    if source == "site":
        site.write_text(f"[global]\nextra-index-url = {evil}\n")
    elif source == "user":
        (home / ".config" / "pip" / "pip.conf").write_text(f"[global]\nextra-index-url = {evil}\n")
    else:
        env_index = evil
    try:
        # positive control: without the guard the planted index is consulted
        assert evil in _indexes(py, home, [], [], env_index)
        if source == "site":
            # --isolated alone still reads the site file: the reason for PIP_CONFIG_FILE
            assert evil in _indexes(py, home, [], list(_PIP_INDEX), env_index)
        assert _indexes(py, home, list(_PIP_ENV), list(_PIP_INDEX), env_index) == PYPI_ONLY
    finally:
        site.unlink(missing_ok=True)


# ------------------------------------------- PyPI-only trees (B5 review C1): a private name


@pytest.mark.parametrize(
    "conf",
    [
        b"global.extra-index-url='https://pkgs.corp.example/simple'\n",
        b"global.index-url='https://pkgs.corp.example/simple'\n",
        b"install.find-links='/srv/wheels'\n",
        b"global.no-index='true'\n",
        b"global.timeout='60'\nsite.extra-index-url='http://x'\n",
    ],
)
def test_a_tree_whose_pip_config_names_another_source_is_refused(conf):
    """A private `corp-utils` and a same-name higher PyPI release: never the PyPI one."""
    s = Script().result("sources", ok(conf)).stop_after("sources")
    f = good_fetcher()
    res, r = run(s, fetcher=f)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision is not None and res.decision.verdict == "refuse"
    assert res.decision.reason.startswith("source: the tree's pip config")
    assert step(res, "source_check").ok is False
    assert f.calls == []  # refused before the dry run and any lookup
    assert not any("--dry-run" in c.argv for c in r.calls)


@pytest.mark.parametrize(
    "conf",
    [
        b"",
        b"global.index-url='https://pypi.org/simple'\n",
        b"global.index-url='https://pypi.org/simple/'\nglobal.timeout='60'\n",
        b"global.trusted-host='pypi.org'\n",
    ],
)
def test_a_pypi_only_pip_config_passes(conf):
    res, _ = run(Script().result("sources", ok(conf)))
    assert res.outcome == "passed"
    assert step(res, "source_check").ok is True


@pytest.mark.parametrize("out", [ok(b"not a config line\n"), ok(rc=1), ok(b"\xff\n")])
def test_unreadable_pip_config_is_did_not_run(out):
    s = Script().result("sources", out).stop_after("sources")
    res, _ = run(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert res.decision is None


@pytest.mark.parametrize(
    "line",
    [
        "--extra-index-url https://pkgs.corp.example/simple",
        "-i https://pkgs.corp.example/simple",
        "--index-url=https://pkgs.corp.example/simple",
        "-f /srv/wheels",
        "--find-links=https://x.example/wheels",
        "--no-index",
        "corp-utils @ https://pkgs.corp.example/corp_utils-1.4.0-py3-none-any.whl",
        "git+https://git.corp.example/corp-utils.git#egg=corp-utils",
        "./vendor/corp_utils-1.4.0-py3-none-any.whl",
    ],
)
def test_a_manifest_naming_another_source_is_refused(line):
    text = OLD_TEXT + line.encode() + b"\n"
    s = Script().result("fp_before", fp(text)).result("fp_after_plan", fp(text))
    s.result("pre_read", ok(text)).stop_after("pre_read")
    res, r = run(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision is not None and res.decision.verdict == "refuse"
    assert res.decision.reason.startswith("source: the manifest names")
    assert not any(c.argv[0] == "cp" for c in r.calls)


@pytest.mark.parametrize(
    "line", ["-i https://pypi.org/simple/", "--index-url=https://pypi.org/simple", "# -f /x"]
)
def test_a_manifest_naming_pypi_itself_passes(line):
    text = OLD_TEXT + line.encode() + b"\n"
    synced = NEW_TEXT + line.encode() + b"\n"
    s = Script().result("fp_before", fp(text)).result("fp_after_plan", fp(text))
    s.result("pre_read", ok(text)).result("backup_verify", ok(text))
    s.result("verify_install", fp(text, {**BASE_INSTALLED, "examplepkg": "1.2.3"}))
    s.result("pin_read", ok(text))
    s.set("pin_write", (s.c.tee(), OWNER, ok(synced), synced))
    s.result("manifest_reread", ok(synced))
    res, _ = run(s)
    assert res.outcome == "passed", res.steps


# --------------------------------------------------------- review M6: missing artifact cases


def test_only_a_transitive_files_bad_digest_refuses_the_whole_row():
    """The named package's file is good; an installed dependency (mixed-case, underscore name
    in pip's report) is upgraded with a file whose digest PyPI does not list."""
    deps = (("examplepkg", "1.2.3", wheel_sha("examplepkg", "1.2.3")), ("Flask", "3.0.1", "e" * 64))
    items = [
        {
            "metadata": {"name": n, "version": v},
            "download_info": {"url": wheel_url(n, v), "archive_info": {"hashes": {"sha256": h}}},
        }
        for n, v, h in deps
    ]
    s = Script().result("plan", ok(json.dumps({"version": "1", "install": items}).encode()))
    targets = {"examplepkg": "1.2.3", "flask": "3.0.1"}
    s.set(
        "dependents",
        (s.c.dependents(targets=targets, replaced={"examplepkg": [], "flask": []}), OWNER, NOT_BLOCKED),
    )  # fmt: skip
    s.set(
        "provenance",
        (s.c.provenance("examplepkg", "flask"), OWNER, meta_out(examplepkg="1.2.0", flask="3.0.0")),
    )
    s.stop_after("fp_after_plan")
    f = good_fetcher()
    f.responses[url("flask", "3.0.1")] = pypi_body("flask", "3.0.1")
    f.responses[url("flask", "3.0.0")] = pypi_body("flask", "3.0.0")
    res, r = run(s, fetcher=f)
    st = _refused(res, r)
    assert st.detail == "artifact: flask==3.0.1: the planned file is not one PyPI lists for it"


# ------------------------------------- provenance (B5 review R1): the installed copy is PyPI's


def test_a_private_build_of_the_installed_version_is_refused():
    """The B5 attack: a private `examplepkg 1.2.0` (from an index named only on a deploy
    command line, so neither the pip config nor the manifest shows it) and a public
    `examplepkg 1.2.3` on PyPI. The installed METADATA is not a PyPI build: refused."""
    s = Script().result(
        "provenance", ok(b'{"metadata": {"examplepkg": ["1.2.0", "' + b"f" * 64 + b'"]}}\n')
    )
    s.stop_after("fp_after_plan")
    res, r = run(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision is not None and res.decision.verdict == "refuse"
    st = step(res, "provenance")
    assert st.ok is False
    assert st.detail.startswith(
        "provenance: examplepkg 1.2.0: the installed copy is not PyPI's build"
    )
    assert res.install_sent is False and not any(c.argv[0] == "cp" for c in r.calls)


def test_an_installed_version_pypi_does_not_have_is_refused():
    f = good_fetcher()
    f.responses[url("examplepkg", "1.2.0")] = NotFoundError(url("examplepkg", "1.2.0"))
    res, _ = run(Script().stop_after("fp_after_plan"), fetcher=f)
    assert res.decision is not None and res.decision.verdict == "refuse"
    assert "not PyPI's build" in step(res, "provenance").detail


def test_installed_copy_missing_from_the_read_is_refused():
    s = Script().result("provenance", ok(b'{"metadata": {}}\n')).stop_after("fp_after_plan")
    res, _ = run(s)
    assert res.decision is not None and res.decision.verdict == "refuse"
    assert "could not be read" in step(res, "provenance").detail


def test_pypi_lookup_failure_for_the_installed_version_is_did_not_run():
    f = good_fetcher()
    f.responses[url("examplepkg", "1.2.0")] = FetchError(url("examplepkg", "1.2.0"), "timeout")
    res, _ = run(Script().stop_after("fp_after_plan"), fetcher=f)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert res.decision is None


@pytest.mark.parametrize(
    "out",
    [ok(rc=4), ok(b"not json"), ok(b'{"metadata": {"examplepkg": ["1.2.0", "XYZ"]}}'), ok(b"[]")],
)
def test_unreadable_installed_metadata_is_did_not_run(out):
    s = Script().result("provenance", out).stop_after("fp_after_plan")
    res, _ = run(s)
    assert res.outcome == "did_not_run" and res.all_checks_ran is False
    assert step(res, "provenance_read").ok is False
    assert step(res, "fingerprint_after_plan").ok is True  # 0015: still proven write-free


def test_pypi_release_collects_core_metadata_digests():
    body = pypi_body("examplepkg", "1.2.3")
    body["urls"].append(
        {"upload_time_iso_8601": "2026-11-20T09:30:00Z", "core-metadata": False,
         "data-dist-info-metadata": {"sha256": "c" * 64}}
    )  # fmt: skip
    body["urls"].append({"upload_time_iso_8601": "2026-11-20T09:30:00Z", "core-metadata": False})
    info = pypi_release(FakeFetcher({url("examplepkg", "1.2.3"): body}), "examplepkg", "1.2.3")
    assert info.metadata_sha256 == frozenset({meta_sha("examplepkg", "1.2.3"), "c" * 64})


def test_metadata_snippet_hashes_the_installed_metadata_bytes(real_venv):
    """Run for real: pip's own METADATA in a fresh venv, byte for byte; an absent name is
    left out. (A PyPI wheel's METADATA is copied verbatim by pip, which is what makes the
    digest comparable with PyPI's core-metadata digest; checked by hand against six 1.17.0
    and flask 3.0.0 on 2026-12-05.)"""
    py = real_venv / "bin" / "python"
    meta = next(real_venv.glob("lib/python*/site-packages/pip-*.dist-info/METADATA"))
    want = hashlib.sha256(meta.read_bytes()).hexdigest()
    out = subprocess.run(
        [str(py), "-I", "-B", "-c", METADATA_SNIPPET, json.dumps(["pip", "not-installed"])],
        capture_output=True, timeout=60, check=True, stdin=subprocess.DEVNULL,
    )  # fmt: skip
    body = json.loads(out.stdout)
    assert list(body["metadata"]) == ["pip"]
    assert body["metadata"]["pip"][1] == want


def test_metadata_snippet_bad_argument_exits_4(real_venv):
    py = real_venv / "bin" / "python"
    out = subprocess.run(
        [str(py), "-I", "-B", "-c", METADATA_SNIPPET, '{"x": 1}'],
        capture_output=True, timeout=60, check=False, stdin=subprocess.DEVNULL,
    )  # fmt: skip
    assert out.returncode == 4 and out.stdout == b""


# ------------------------------------------------------------ review round 2 minors (M1-M3)


def test_hashes_file_is_never_written_through_an_existing_path(tmp_path):
    """M2: the owner's write refuses a symlink (or any file) already at the hashes path."""
    target = tmp_path / "victim.txt"
    target.write_bytes(b"keep\n")
    link = tmp_path / ".autohotfix-hashes-run-7.txt"
    link.symlink_to(target)
    out = subprocess.run(
        [*Script().c.tee_hashes()[:-1], str(link)], input=b"x==1 --hash=sha256:0\n",
        capture_output=True, timeout=30, check=False,
    )  # fmt: skip
    assert out.returncode != 0
    assert target.read_bytes() == b"keep\n"
    fresh = tmp_path / "fresh.txt"  # positive control: a new path is written
    subprocess.run([*Script().c.tee_hashes()[:-1], str(fresh)], input=b"ok\n", check=True)
    assert fresh.read_bytes() == b"ok\n"


@pytest.mark.parametrize("conf", [b"global.no-index='false'\n", b"global.extra-index-url=''\n"])
def test_harmless_source_settings_pass(conf):
    res, _ = run(Script().result("sources", ok(conf)))
    assert res.outcome == "passed"


@pytest.mark.parametrize(
    ("line", "source"),
    [
        ("-e ./libs/corp", True),
        ("--editable=git+https://x.example/y.git#egg=y", True),
        ("corp_utils-1.4.0-py3-none-any.whl", True),
        ("wheels/corp_utils-1.4.0-py3-none-any.whl", True),
        ("-r requirements/base.txt", False),
        ("--constraint=constraints/c.txt", False),
        ('flask==3.0.0 ; python_version >= "3.9"', False),
        ("--only-binary :all:", False),
    ],
)
def test_manifest_sources_shapes(line, source):
    assert bool(manifest_sources(line + "\n")) is source


def test_hashes_file_refuses_a_link_to_a_fifo(tmp_path):
    """Round 3 N1: noclobber alone lets a link to a FIFO through (a reader attached); the
    plain-file check after the write refuses it."""
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    link = tmp_path / ".autohotfix-hashes-run-7.txt"
    link.symlink_to(fifo)
    reader = subprocess.Popen(["cat", str(fifo)], stdout=subprocess.PIPE)
    try:
        out = subprocess.run(
            [*Script().c.tee_hashes()[:-1], str(link)], input=b"x==1 --hash=sha256:0\n",
            capture_output=True, timeout=30, check=False,
        )  # fmt: skip
    finally:
        reader.communicate(timeout=30)
    assert out.returncode != 0


# ---------------------------------- an .egg-info (legacy) install: a refusal, not did_not_run


def test_an_egg_info_install_is_refused_not_did_not_run():
    """The installed copy has no wheel METADATA (an .egg-info or legacy install): nothing can
    show it is PyPI's build, so the row is a complete refusal, every run the same, instead of
    a did_not_run that never resolves. No PyPI lookup is needed for it."""
    s = Script().result("provenance", ok(b'{"metadata": {"examplepkg": ["1.2.0", null]}}\n'))
    s.stop_after("fp_after_plan")
    f = good_fetcher()
    res, r = run(s, fetcher=f)
    assert res.outcome == "did_not_run" and res.all_checks_ran is True
    assert res.decision is not None and res.decision.verdict == "refuse"
    st = step(res, "provenance")
    assert st.ok is False and "installed without a wheel's METADATA" in st.detail
    assert step(res, "provenance_read").ok is True
    assert url("examplepkg", "1.2.0") not in f.calls
    assert res.install_sent is False and not any(c.argv[0] == "cp" for c in r.calls)


@pytest.mark.parametrize("bad", [b'["1.2.0", 7]', b"[null, null]", b'["1.2.0"]'])
def test_other_metadata_shapes_stay_did_not_run(bad):
    s = Script().result("provenance", ok(b'{"metadata": {"examplepkg": ' + bad + b"}}\n"))
    res, _ = run(s.stop_after("fp_after_plan"))
    assert res.outcome == "did_not_run" and res.all_checks_ran is False


def test_metadata_snippet_reports_legacy_installs_as_null(tmp_path):
    """Run for real in a bare venv: a wheel install (dist-info + METADATA) is hashed; an
    .egg-info directory (PKG-INFO, no METADATA) and a single-file .egg-info are null; a
    broken dist-info (METADATA a directory, so importlib reads no name or version) still exits
    4: a broken install is never reported as "legacy"."""
    d = tmp_path / "v"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(d)
    site = next(d.glob("lib/python*/site-packages"))
    whl = site / "wheelpkg-3.0.dist-info"
    whl.mkdir()
    meta = b"Metadata-Version: 2.1\nName: wheelpkg\nVersion: 3.0\n"
    (whl / "METADATA").write_bytes(meta)
    egg = site / "eggdir-1.0-py3.13.egg-info"
    egg.mkdir()
    (egg / "PKG-INFO").write_text("Metadata-Version: 1.1\nName: eggdir\nVersion: 1.0\n")
    (site / "eggfile-2.0-py3.13.egg-info").write_text(
        "Metadata-Version: 1.1\nName: eggfile\nVersion: 2.0\n"
    )
    py = d / "bin" / "python"
    names = ["wheelpkg", "eggdir", "eggfile"]
    out = subprocess.run(
        [str(py), "-I", "-B", "-c", METADATA_SNIPPET, json.dumps(names)],
        capture_output=True, timeout=60, check=True, stdin=subprocess.DEVNULL,
    )  # fmt: skip
    assert json.loads(out.stdout) == {
        "metadata": {
            "wheelpkg": ["3.0", hashlib.sha256(meta).hexdigest()],
            "eggdir": ["1.0", None],
            "eggfile": ["2.0", None],
        }
    }
    (whl / "METADATA").unlink()
    (whl / "METADATA").mkdir()  # control: a broken dist-info stays exit 4, not null
    bad = subprocess.run(
        [str(py), "-I", "-B", "-c", METADATA_SNIPPET, json.dumps(["wheelpkg"])],
        capture_output=True, timeout=60, check=False, stdin=subprocess.DEVNULL,
    )  # fmt: skip
    assert bad.returncode == 4 and bad.stdout == b""
