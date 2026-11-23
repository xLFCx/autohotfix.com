# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import os
import subprocess
from pathlib import Path

import pytest

HOOKS = Path(__file__).resolve().parent.parent / ".githooks"


def priv() -> str:
    parts = ["10", "1", "2", "3"]
    return ".".join(parts)


def git(repo, *args, env=None, check=True):
    return subprocess.run(
        ["git", *args], cwd=repo, env=env, capture_output=True, text=True, check=check
    )


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q")
    git(r, "config", "user.email", "t@example.com")
    git(r, "config", "user.name", "t")
    git(r, "config", "core.hooksPath", str(HOOKS))
    return r


@pytest.fixture
def env(tmp_path):
    dl = tmp_path / "deny.txt"
    dl.write_text("secret-host\n")
    e = {k: v for k, v in os.environ.items() if not k.startswith("AUTOHOTFIX_")}
    e["AUTOHOTFIX_DENYLIST"] = str(dl)
    e["GIT_CONFIG_GLOBAL"] = "/dev/null"
    e["GIT_CONFIG_NOSYSTEM"] = "1"
    return e


def commit(repo, env):
    return git(repo, "commit", "-q", "-m", "x", env=env, check=False)


def test_clean_commit_passes(repo, env):
    (repo / "a.txt").write_text("hello\n")
    git(repo, "add", "a.txt")
    assert commit(repo, env).returncode == 0


def test_staged_leak_is_refused(repo, env):
    (repo / "a.txt").write_text(priv() + "\n")
    git(repo, "add", "a.txt")
    r = commit(repo, env)
    assert r.returncode != 0
    assert "private IPv4" in r.stderr


def test_leak_staged_then_working_copy_cleaned_is_refused(repo, env):
    f = repo / "a.txt"
    f.write_text(priv() + "\n")
    git(repo, "add", "a.txt")
    f.write_text("clean\n")
    assert commit(repo, env).returncode != 0


def test_filename_with_spaces_is_scanned(repo, env):
    (repo / "my file.txt").write_text("see secret-host.lan\n")
    git(repo, "add", "my file.txt")
    r = commit(repo, env)
    assert r.returncode != 0
    assert "denylist entry" in r.stderr


def test_missing_denylist_is_did_not_run(repo, env):
    env["AUTOHOTFIX_DENYLIST"] = "/nonexistent/deny.txt"
    (repo / "a.txt").write_text("hello\n")
    git(repo, "add", "a.txt")
    r = commit(repo, env)
    assert r.returncode != 0
    assert "DID NOT RUN" in r.stderr


def test_opt_out_warns_and_runs_generic_rules(repo, env):
    env["AUTOHOTFIX_DENYLIST"] = "/nonexistent/deny.txt"
    env["AUTOHOTFIX_LEAK_NO_DENYLIST"] = "1"
    (repo / "a.txt").write_text("hello\n")
    git(repo, "add", "a.txt")
    r = commit(repo, env)
    assert r.returncode == 0
    assert "WARNING" in r.stderr
    (repo / "b.txt").write_text(priv() + "\n")
    git(repo, "add", "b.txt")
    assert commit(repo, env).returncode != 0


@pytest.mark.parametrize("sub", [".superpowers", "pkg/__pycache__", ".venv"])
def test_force_added_leak_under_skipped_dir_is_refused(repo, env, sub):
    d = repo / sub
    d.mkdir(parents=True)
    (d / "x.md").write_text(priv() + "\n")
    git(repo, "add", "-f", f"{sub}/x.md")
    r = commit(repo, env)
    assert r.returncode != 0
    assert "private IPv4" in r.stderr
