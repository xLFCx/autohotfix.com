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


# -- fix round 1 ----------------------------------------------------------------------------


def test_path_traversal_past_allowlist_is_a_hit(tmp_path):
    assert line_hits(tmp_path, p("etc", "ssh", "..", "..", "root", "x"))
    assert line_hits(tmp_path, p("opt", "autohotfix", "..", "x"))
    assert line_hits(tmp_path, p("etc", "ssh", "sshd_config")) == []


def test_unexpected_exception_is_did_not_run(monkeypatch, tmp_path, capsys):
    import tools.leak_gate as lg

    f = tmp_path / "a.txt"
    f.write_text("clean\n")

    def boom(*a, **k):
        raise RuntimeError("synthetic")

    monkeypatch.setattr(lg, "scan", boom)
    assert lg.main([str(f)]) == 2
    assert "synthetic" in capsys.readouterr().err


def run_msg_hook(repo, env, text):
    mf = repo / "MSG"
    mf.write_text(text)
    return subprocess.run(
        ["sh", str(HOOKS / "commit-msg"), str(mf)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_commit_msg_ignores_git_comment_lines(repo, env):
    svc = "svc" + "-abcd"
    assert run_msg_hook(repo, env, f"fix: x\n\n# On branch {svc}\n").returncode == 0


def test_commit_msg_ignores_everything_after_scissors(repo, env):
    scissors = "# " + "-" * 24 + " >8 " + "-" * 24
    text = f"fix: x\n{scissors}\ndiff --git a/f b/f\n+{priv()}\n"
    assert run_msg_hook(repo, env, text).returncode == 0
    # a leak ABOVE the scissors, and one on a non-comment line, is still refused
    assert run_msg_hook(repo, env, f"fix: {priv()}\n{scissors}\n").returncode == 1


def test_commit_msg_git_commit_e_with_comment_branch(repo, env):
    svc = "svc" + "-abcd"
    quick_commit(repo, env, "z.txt", "z\n")
    git(repo, "checkout", "-q", "-b", svc, env=env)
    (repo / "a.txt").write_text("hello\n")
    git(repo, "add", "a.txt", env=env)
    env["GIT_EDITOR"] = "true"
    r = git(repo, "commit", "-q", "-e", "-m", "fix: x", env=env, check=False)
    assert r.returncode == 0, r.stderr


@pytest.fixture
def bare(tmp_path, repo, env):
    b = tmp_path / "remote.git"
    git(tmp_path, "init", "-q", "--bare", str(b))
    git(repo, "remote", "add", "origin", str(b))
    return b


def push(repo, env, *refspec):
    return git(repo, "push", "-q", "origin", *refspec, env=env, check=False)


def test_real_push_clean_commit_on_clean_base(repo, env, bare):
    quick_commit(repo, env, "a.txt", "one\n")
    git(repo, "branch", "-M", "main", env=env)
    assert push(repo, env, "main").returncode == 0
    quick_commit(repo, env, "b.txt", "two\n")
    assert push(repo, env, "main").returncode == 0


def test_real_push_removing_a_leak_is_allowed_but_adding_is_not(repo, env, bare):
    quick_commit(repo, env, "a.txt", "base\n")
    git(repo, "branch", "-M", "main", env=env)
    assert push(repo, env, "main").returncode == 0
    quick_commit(repo, env, "a.txt", "base\n" + priv() + "\n", msg="A")
    # A adds the leak: refused
    r = push(repo, env, "main")
    assert r.returncode != 0 and "private IPv4" in r.stdout + r.stderr
    # pretend A was published earlier (remote already at A), then B removes the leak
    git(repo, "push", "-q", "--no-verify", "origin", "main", env=env)
    quick_commit(repo, env, "a.txt", "base\n", msg="B")
    assert push(repo, env, "main").returncode == 0
    # a NEW branch push of commits the remote already holds adds nothing new: A is public
    r = push(repo, env, "main:refs/heads/fresh")
    assert r.returncode == 0, r.stdout + r.stderr


def test_real_push_new_ref_scans_commits_the_remote_does_not_have(repo, env, bare):
    quick_commit(repo, env, "a.txt", "base\n")
    git(repo, "branch", "-M", "main", env=env)
    assert push(repo, env, "main").returncode == 0
    quick_commit(repo, env, "b.txt", priv() + "\n", msg="C")
    r = push(repo, env, "main:refs/heads/fresh")
    assert r.returncode != 0 and "private IPv4" in r.stdout + r.stderr
    assert "fresh" not in git(bare, "branch", "--list", env=env).stdout


def test_real_push_new_ref_scans_leaky_file_name_the_remote_does_not_have(repo, env, bare):
    quick_commit(repo, env, "a.txt", "base\n")
    git(repo, "branch", "-M", "main", env=env)
    assert push(repo, env, "main").returncode == 0
    quick_commit(repo, env, "secret-host.txt", "x\n", msg="C")
    r = push(repo, env, "main:refs/heads/fresh")
    assert r.returncode != 0 and "denylist entry" in r.stdout + r.stderr


def test_real_push_new_tag_on_published_history_with_old_leak_is_allowed(repo, env, bare):
    # the release-tag case: history the remote already holds once added a generic hit
    quick_commit(repo, env, "a.txt", "base\n" + priv() + "\n", msg="A")
    git(repo, "branch", "-M", "main", env=env)
    git(repo, "push", "-q", "--no-verify", "origin", "main", env=env)
    quick_commit(repo, env, "a.txt", "base\n", msg="B")
    assert push(repo, env, "main").returncode == 0
    _tag(repo, env, "v1", "main", "clean notes")
    r = push(repo, env, "refs/tags/v1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert git(bare, "tag", "-l", env=env).stdout.strip() == "v1"
    # ...while the tag's own message is still scanned
    _tag(repo, env, "v2", "main", "notes " + priv())
    assert "private IPv4" in _refused(push(repo, env, "refs/tags/v2"))


def test_pre_push_unreadable_remote_scans_the_whole_history(repo, env):
    # push_hook names a remote that does not exist: ls-remote fails, the full history is scanned
    quick_commit(repo, env, "a.txt", priv() + "\n", msg="A")
    sha = quick_commit(repo, env, "a.txt", "clean\n", msg="B")
    r = push_hook(repo, env, f"refs/heads/main {sha} refs/heads/main {ZERO}\n")
    assert r.returncode == 1 and "private IPv4" in r.stdout + r.stderr
    assert "scanning the whole history" in r.stderr


def test_real_push_merge_resolution_leak_is_refused(repo, env, bare):
    quick_commit(repo, env, "a.txt", "base\n")
    git(repo, "branch", "-M", "main", env=env)
    git(repo, "push", "-q", "--no-verify", "origin", "main", env=env)
    git(repo, "checkout", "-q", "-b", "side", env=env)
    quick_commit(repo, env, "a.txt", "side\n", msg="side")
    git(repo, "checkout", "-q", "main", env=env)
    quick_commit(repo, env, "a.txt", "main\n", msg="main")
    git(repo, "merge", "--no-verify", "-q", "side", env=env, check=False)
    (repo / "a.txt").write_text("resolved " + priv() + "\n")
    git(repo, "add", "a.txt", env=env)
    git(repo, "commit", "-q", "--no-verify", "-m", "merge", env=env)
    r = push(repo, env, "main")
    assert r.returncode != 0
    assert "private IPv4" in r.stdout + r.stderr


@pytest.mark.parametrize("setting", ["color.ui=always", "color.diff=always"])
def test_real_push_leak_refused_with_forced_color(repo, env, bare, setting):
    quick_commit(repo, env, "a.txt", "base\n")
    git(repo, "branch", "-M", "main", env=env)
    git(repo, "push", "-q", "--no-verify", "origin", "main", env=env)
    quick_commit(repo, env, "a.txt", "base\n" + priv() + "\n", msg="A")
    r = git(repo, "-c", setting, "push", "-q", "origin", "main", env=env, check=False)
    assert r.returncode != 0
    assert "private IPv4" in r.stdout + r.stderr


# -- fix round 3: git settings that change what `git log` prints ---------------------------


def _base_pushed(repo, env):
    quick_commit(repo, env, "base.txt", "base\n")
    git(repo, "branch", "-M", "main", env=env)
    git(repo, "push", "-q", "--no-verify", "origin", "main", env=env)


def _refused(r):
    assert r.returncode != 0, r.stderr
    return r.stdout + r.stderr


def test_real_push_binary_attribute_does_not_hide_a_leak(repo, env, bare):
    _base_pushed(repo, env)
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "attributes").write_text("*.txt binary\n")
    quick_commit(repo, env, "a.txt", priv() + "\n")
    assert "private IPv4" in _refused(push(repo, env, "main"))


def test_real_push_show_root_false_does_not_hide_root_commit(repo, env, bare):
    quick_commit(repo, env, "a.txt", priv() + "\n")
    quick_commit(repo, env, "b.txt", "fine\n")
    git(repo, "branch", "-M", "main", env=env)
    r = git(repo, "-c", "log.showRoot=false", "push", "-q", "origin", "main", env=env, check=False)
    assert "private IPv4" in _refused(r)


def test_real_push_utf16_log_encoding_does_not_hide_message_leak(repo, env, bare):
    _base_pushed(repo, env)
    quick_commit(repo, env, "a.txt", "fine\n", msg="note secret-host here")
    r = git(
        repo, "-c", "i18n.logOutputEncoding=UTF-16", "push", "-q", "origin", "main",
        env=env, check=False,
    )  # fmt: skip
    assert "denylist entry" in _refused(r)


def test_real_push_file_name_leak_is_refused(repo, env, bare):
    _base_pushed(repo, env)
    quick_commit(repo, env, "notes-secret-host.txt", "fine\n")
    assert "file name" in _refused(push(repo, env, "main"))


def test_real_push_renamed_to_leaky_name_is_refused(repo, env, bare):
    quick_commit(repo, env, "ok.txt", "some longer content so rename detection works\n" * 3)
    _base_pushed(repo, env)
    git(repo, "mv", "ok.txt", "secret-host.txt", env=env)
    git(repo, "commit", "-q", "--no-verify", "-m", "rename", env=env)
    assert "file name" in _refused(push(repo, env, "main"))


# -- fix round 4: copy detection, replace refs, label ---------------------------------------


def test_real_push_copy_to_leaky_name_is_refused_with_copy_detection(repo, env, bare):
    body = "some longer content so copy detection works\n" * 3
    quick_commit(repo, env, "base.txt", body)
    git(repo, "branch", "-M", "main", env=env)
    git(repo, "push", "-q", "--no-verify", "origin", "main", env=env)
    (repo / "secret-host.txt").write_text(body)
    (repo / "base.txt").write_text(body + "changed\n")
    git(repo, "add", "-A", env=env)
    git(repo, "commit", "-q", "--no-verify", "-m", "copy", env=env)
    shown = git(
        repo, "-c", "diff.renames=copies", "log", "-1", "--name-status", "--format=", env=env
    )
    assert "\nC100\t" in "\n" + shown.stdout, shown.stdout  # the setting really reports a copy
    r = git(repo, "-c", "diff.renames=copies", "push", "-q", "origin", "main", env=env, check=False)
    assert "file name" in _refused(r)


def test_real_push_replace_ref_does_not_hide_a_leaky_commit(repo, env, bare):
    _base_pushed(repo, env)
    leaky = quick_commit(repo, env, "a.txt", priv() + "\n", msg="leak")
    git(repo, "reset", "-q", "--hard", "HEAD~1", env=env)
    clean = quick_commit(repo, env, "a.txt", "fine\n", msg="clean")
    git(repo, "reset", "-q", "--hard", leaky, env=env)
    git(repo, "replace", leaky, clean, env=env)
    r = push(repo, env, "main")
    assert "private IPv4" in _refused(r)
    remote = git(bare, "rev-parse", "main", env=env, check=False).stdout.strip()
    assert remote != leaky


def test_real_push_file_name_label_is_not_doubled(repo, env, bare):
    _base_pushed(repo, env)
    quick_commit(repo, env, "notes-secret-host.txt", "fine\n")
    out = _refused(push(repo, env, "main"))
    assert "file names of file names" not in out
    assert "leak gate failed on file names " in out


def test_names_from_nul_and_scan_share_file_name_hits(tmp_path, monkeypatch):
    import tools.leak_gate as lg

    assert hasattr(lg, "name_hits")
    hits = lg.name_hits("notes-Secret-Host.txt", ["secret-host"])
    assert hits and all(h.line == 0 and h.reason.startswith("file name: ") for h in hits)


# -- final review I3: annotated tags are scanned, not peeled ---------------------------------


def _tag(repo, env, name, target, msg, tagger=None):
    e = dict(env)
    if tagger:
        e["GIT_COMMITTER_NAME"], e["GIT_COMMITTER_EMAIL"] = tagger
    git(repo, "tag", "-a", name, target, "-m", msg, env=e)


def test_real_push_annotated_tag_message_leak_is_refused(repo, env, bare):
    _base_pushed(repo, env)
    _tag(repo, env, "v1", "main", "release notes " + priv())
    assert "private IPv4" in _refused(push(repo, env, "refs/tags/v1"))
    assert git(bare, "tag", "-l", env=env).stdout.strip() == ""


def test_real_push_annotated_tag_tagger_leak_is_refused(repo, env, bare):
    _base_pushed(repo, env)
    _tag(repo, env, "v1", "main", "clean notes", tagger=("t", "t@secret-host.example"))
    assert "denylist entry" in _refused(push(repo, env, "refs/tags/v1"))


def test_real_push_clean_annotated_tag_is_allowed(repo, env, bare):
    _base_pushed(repo, env)
    _tag(repo, env, "v1", "main", "clean notes")
    r = push(repo, env, "refs/tags/v1")
    assert r.returncode == 0, r.stderr
    assert git(bare, "tag", "-l", env=env).stdout.strip() == "v1"


def test_real_push_nested_tag_inner_message_is_scanned(repo, env, bare):
    _base_pushed(repo, env)
    _tag(repo, env, "inner", "main", "inner notes " + priv())
    _tag(repo, env, "outer", "inner", "outer notes, clean")
    assert "private IPv4" in _refused(push(repo, env, "refs/tags/outer"))


# -- a ref that peels to a tree or blob would upload its content unscanned --------------------


def _blob_sha(repo, env):
    (repo / "blob.txt").write_text("blob content\n")
    return git(repo, "hash-object", "-w", "blob.txt", env=env).stdout.strip()


def _refused_not_commit(r, ref, typ):
    out = _refused(r)
    assert (
        f"pre-push: {ref} points at a {typ}, not a commit (refused: its content would be pushed unscanned)"
        in out
    )
    return out


def test_real_push_lightweight_tag_on_blob_is_refused(repo, env, bare):
    _base_pushed(repo, env)
    git(repo, "update-ref", "refs/tags/b1", _blob_sha(repo, env), env=env)
    _refused_not_commit(push(repo, env, "refs/tags/b1"), "refs/tags/b1", "blob")
    assert git(bare, "tag", "-l", env=env).stdout.strip() == ""


def test_real_push_annotated_tag_on_blob_is_refused(repo, env, bare):
    _base_pushed(repo, env)
    _tag(repo, env, "b2", _blob_sha(repo, env), "clean notes")
    _refused_not_commit(push(repo, env, "refs/tags/b2"), "refs/tags/b2", "blob")
    assert git(bare, "tag", "-l", env=env).stdout.strip() == ""


def test_real_push_annotated_tag_on_tree_is_refused(repo, env, bare):
    _base_pushed(repo, env)
    _tag(repo, env, "t1", "main^{tree}", "clean notes")
    _refused_not_commit(push(repo, env, "refs/tags/t1"), "refs/tags/t1", "tree")
    assert git(bare, "tag", "-l", env=env).stdout.strip() == ""


def test_real_push_branch_and_commit_tag_still_allowed(repo, env, bare):
    _base_pushed(repo, env)
    _tag(repo, env, "v2", "main", "clean notes")
    r = push(repo, env, "refs/tags/v2")
    assert r.returncode == 0, r.stderr
    assert git(bare, "tag", "-l", env=env).stdout.strip() == "v2"


def test_real_push_delete_of_ref_unaffected(repo, env, bare):
    _base_pushed(repo, env)
    _tag(repo, env, "v3", "main", "clean notes")
    assert push(repo, env, "refs/tags/v3").returncode == 0
    r = push(repo, env, ":refs/tags/v3")
    assert r.returncode == 0, r.stderr


# -- final review M7: more ways to point a pushed ref at a blob ---------------------------


def _remote_refs(bare, env):
    return git(bare, "for-each-ref", "--format=%(refname) %(objectname)", env=env).stdout


def test_real_push_tag_on_tag_on_blob_is_refused(repo, env, bare):
    _base_pushed(repo, env)
    _tag(repo, env, "inner", _blob_sha(repo, env), "clean inner notes")
    _tag(repo, env, "outer", "inner", "clean outer notes")
    before = _remote_refs(bare, env)
    _refused_not_commit(push(repo, env, "refs/tags/outer"), "refs/tags/outer", "blob")
    assert _remote_refs(bare, env) == before


def test_real_push_raw_blob_sha_refspec_is_refused(repo, env, bare):
    _base_pushed(repo, env)
    sha = _blob_sha(repo, env)
    before = _remote_refs(bare, env)
    out = _refused(push(repo, env, f"{sha}:refs/tags/x"))
    assert "points at a blob, not a commit" in out
    assert _remote_refs(bare, env) == before
    assert git(bare, "cat-file", "-e", sha, env=env, check=False).returncode != 0


def test_real_push_multi_ref_with_one_blob_refuses_all(repo, env, bare):
    _base_pushed(repo, env)
    quick_commit(repo, env, "c.txt", "clean\n")
    _tag(repo, env, "v9", "main", "clean notes")
    git(repo, "update-ref", "refs/tags/b9", _blob_sha(repo, env), env=env)
    before = _remote_refs(bare, env)
    out = _refused(push(repo, env, "main", "refs/tags/v9", "refs/tags/b9"))
    assert "refs/tags/b9 points at a blob, not a commit" in out
    assert _remote_refs(bare, env) == before
