# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Path, secret, IPv6, file-name rules and the commit-msg / pre-push hooks.

Every leak-looking sample is assembled from parts at runtime so that no literal sits in a
tracked file (the gate scans this repo, including this file).
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tools.leak_gate import scan

HOOKS = Path(__file__).resolve().parent.parent / ".githooks"
SL = "/"


def p(*parts: str) -> str:
    return SL + SL.join(parts)


def line_hits(tmp_path, text: str, deny=()):
    f = tmp_path / "a.txt"
    f.write_text(text + "\n")
    return scan([f], list(deny))


HIT_SAMPLES = {
    "var-www": "see " + p("var", "www", "x"),
    "opt": "run " + p("opt", "x", "app") + " now",
    "etc-fleet": "cfg " + p("etc", "fleet-x"),
    "root": "at " + p("root", "x"),
    "home": "at " + p("home", "svc-x"),
    "service-user": "owner is " + "svc" + "-example",
    "openssh-key": "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
    "rsa-key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "pgp-key": "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----",
    "aws": "k=" + "AKIA" + "ABCDEFGHIJKLMNOP",
    "github": "t=" + "ghp_" + "a1" * 18,
    "stripe": "k=" + "sk_live_" + "abcdEFGH1234" * 2,
    "slack": "t=" + "xox" + "b-" + "1234567890-abcdef",
    "ula": "addr " + "fd" + "12:3456::1",
    "link-local": "addr " + "fe80" + "::1",
    "jwt": "t=" + ".".join(["eyJ" + "hbGciOiJIUzI1", "eyJ" + "zdWIiOiIxMjM0", "abcdefghij12"]),
}


@pytest.mark.parametrize("name", sorted(HIT_SAMPLES))
def test_rule_hits(tmp_path, name):
    hits = line_hits(tmp_path, HIT_SAMPLES[name])
    assert hits, name
    assert all(h.line == 1 for h in hits)


@pytest.mark.parametrize(
    "text",
    [
        p("var", "lib", "autohotfix", "state.json"),
        p("etc", "autohotfix", "config.json"),
        p("opt", "autohotfix", "bin"),
        p("etc", "ssh", "sshd_config"),
        p("etc", "os-release"),
        p("etc", "hosts"),
        p("etc", "systemd", "system"),
        "relative " + "var/www/x" + " and a" + p("etc", "x"),
        "host web.example.lan",
        "doc addr " + "2001" + ":db8::1",
        "time 12:30:45 mac aa:bb:cc:dd:ee:ff",
        "svc-" + "x",  # too short: one character after the prefix
        "an " + "AKIA" + " prefix alone",
    ],
)
def test_allowed(tmp_path, text):
    assert line_hits(tmp_path, text) == []


def test_lookalike_of_own_dir_is_not_allowed(tmp_path):
    assert line_hits(tmp_path, p("opt", "autohotfix-private", "x"))


def test_file_name_denylist_hit(tmp_path, monkeypatch):
    d = tmp_path / "secret-host-notes.md"
    d.write_text("clean\n")
    monkeypatch.chdir(tmp_path)
    hits = scan([Path("secret-host-notes.md")], ["secret-host"])
    assert [(h.line, h.reason) for h in hits] == [(0, "file name: denylist entry")]


def test_file_name_cli_format(tmp_path):
    (tmp_path / "dl").write_text("secret-host\n")
    (tmp_path / "secret-host-notes.md").write_text("clean\n")
    out = subprocess.run(
        [sys.executable, "-m", "tools.leak_gate", "--denylist", "dl", "secret-host-notes.md"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(HOOKS.parent)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 1
    assert "secret-host-notes.md: file name: denylist entry" in out.stdout


def test_file_name_generic_rule(tmp_path, monkeypatch):
    name = "svc" + "-example.txt"
    (tmp_path / name).write_text("clean\n")
    monkeypatch.chdir(tmp_path)
    hits = scan([Path(name)], [])
    assert hits and hits[0].reason.startswith("file name: ")


def test_absolute_parent_dir_is_not_a_file_name_hit(tmp_path):
    # Only the file's own name counts for an absolute path: a checkout living under the
    # operator's home directory must not flag every file in it.
    d = tmp_path / "root" / "x"
    d.mkdir(parents=True)
    f = d / "a.txt"
    f.write_text("clean\n")
    assert scan([f], []) == []


# -- hooks ----------------------------------------------------------------------------------


def git(repo, *args, env=None, check=True, **kw):
    return subprocess.run(
        ["git", *args], cwd=repo, env=env, capture_output=True, text=True, check=check, **kw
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


def priv() -> str:
    first, rest = "10", "1.2.3"
    return f"{first}.{rest}"


def commit_msg(repo, env, msg):
    (repo / "a.txt").write_text("hello\n")
    git(repo, "add", "a.txt")
    return git(repo, "commit", "-q", "-m", msg, env=env, check=False)


def test_commit_msg_clean_passes(repo, env):
    assert commit_msg(repo, env, "fix: tidy").returncode == 0


def test_commit_msg_private_ip_refused(repo, env):
    r = commit_msg(repo, env, "fix: reach " + priv())
    assert r.returncode == 1
    assert "private IPv4" in r.stderr + r.stdout


def test_commit_msg_denylist_term_refused(repo, env):
    r = commit_msg(repo, env, "fix: secret-host is down")
    assert r.returncode == 1


def test_commit_msg_missing_denylist_is_did_not_run(repo, env):
    # run the hook directly: git hides a hook's own exit status behind its own
    msgfile = repo / "MSG"
    msgfile.write_text("fix: tidy\n")
    env["AUTOHOTFIX_DENYLIST"] = "/nonexistent/deny.txt"
    r = subprocess.run(
        ["sh", str(HOOKS / "commit-msg"), str(msgfile)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 2
    assert "DID NOT RUN" in r.stderr
    env["AUTOHOTFIX_LEAK_NO_DENYLIST"] = "1"
    msgfile.write_text("fix: " + priv() + "\n")
    r = subprocess.run(
        ["sh", str(HOOKS / "commit-msg"), str(msgfile)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 1


ZERO = "0" * 40


def push_hook(repo, env, lines):
    return subprocess.run(
        ["sh", str(HOOKS / "pre-push"), "origin", "none"],
        cwd=repo,
        env=env,
        input=lines,
        capture_output=True,
        text=True,
        check=False,
    )


def quick_commit(repo, env, name, text, msg="x", author=None):
    (repo / name).write_text(text)
    git(repo, "add", name, env=env)
    cmd = ["commit", "-q", "--no-verify", "-m", msg]
    if author:
        cmd += ["--author", author]
    git(repo, *cmd, env=env)
    return git(repo, "rev-parse", "HEAD", env=env).stdout.strip()


def test_pre_push_clean_history_passes(repo, env):
    sha = quick_commit(repo, env, "a.txt", "hello\n")
    r = push_hook(repo, env, f"refs/heads/main {sha} refs/heads/main {ZERO}\n")
    assert r.returncode == 0, r.stderr


def test_pre_push_patch_leak_refused(repo, env):
    sha = quick_commit(repo, env, "a.txt", priv() + "\n")
    r = push_hook(repo, env, f"refs/heads/main {sha} refs/heads/main {ZERO}\n")
    assert r.returncode == 1
    assert "private IPv4" in r.stdout


def test_pre_push_range_only_scans_new_commits_patches(repo, env):
    old = quick_commit(repo, env, "a.txt", priv() + "\n")  # leaked, but already published
    new = quick_commit(repo, env, "b.txt", "fine\n")
    r = push_hook(repo, env, f"refs/heads/main {new} refs/heads/main {old}\n")
    assert r.returncode == 0, r.stdout


def test_pre_push_message_and_author_scanned_in_full_history(repo, env):
    old = quick_commit(repo, env, "a.txt", "ok\n", msg="note secret-host here")
    new = quick_commit(repo, env, "b.txt", "fine\n")
    r = push_hook(repo, env, f"refs/heads/main {new} refs/heads/main {old}\n")
    assert r.returncode == 1
    sha2 = quick_commit(repo, env, "c.txt", "fine\n", author="Bob <bob@secret-host.example.com>")
    r = push_hook(repo, env, f"refs/heads/main {sha2} refs/heads/main {sha2}\n")
    assert r.returncode == 1


def test_pre_push_missing_denylist_is_did_not_run(repo, env):
    sha = quick_commit(repo, env, "a.txt", "hello\n")
    env["AUTOHOTFIX_DENYLIST"] = "/nonexistent/deny.txt"
    r = push_hook(repo, env, f"refs/heads/main {sha} refs/heads/main {ZERO}\n")
    assert r.returncode == 2
    assert "DID NOT RUN" in r.stderr


def test_pre_push_git_failure_is_did_not_run(repo, env):
    sha = quick_commit(repo, env, "a.txt", "hello\n")
    bogus = "1" * 40
    r = push_hook(repo, env, f"refs/heads/main {sha} refs/heads/main {bogus}\n")
    assert r.returncode == 2


def test_pre_push_branch_delete_is_skipped(repo, env):
    quick_commit(repo, env, "a.txt", "hello\n")
    r = push_hook(repo, env, f"(delete) {ZERO} refs/heads/old {'1' * 40}\n")
    assert r.returncode == 0


def test_hooks_hold_no_absolute_private_default():
    for h in HOOKS.iterdir():
        assert "/" + "root/" not in h.read_text(), h.name
