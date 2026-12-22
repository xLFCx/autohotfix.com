# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The internal-name rules (session names, guest ids) and the pre-push base commit they start from.

Samples are assembled from parts at runtime: the gate scans this file too.
"""

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_leak_gate_hardening import (  # noqa: F401 - bare, env and repo are fixtures
    HOOKS,
    ZERO,
    _tag,
    bare,
    commit_msg,
    env,
    git,
    line_hits,
    push,
    quick_commit,
    repo,
)
from tools.leak_gate import name_hits, scan_text

ROOT = HOOKS.parent
SESSION = "root" + "-4c"
GUEST = "VM " + "204"


@pytest.mark.parametrize(
    "text",
    [
        "reviewed by " + SESSION + ";",
        SESSION + "'s fix",
        "by (" + "root" + "-77)",
        "by " + "root" + "-5a01bc",
        "on " + GUEST,
        "CT" + "204 is firewalled",
        "like " + "CT " + "204.",
        "LXC " + "#1204",
        "host " + "ct" + "204",
    ],
)
def test_internal_name_is_hit(tmp_path, text):
    assert line_hits(tmp_path, text), text


@pytest.mark.parametrize(
    "text",
    [
        "a root-owned tree, a root-run command, the root-drift check, root-only, root-safe",
        'observe.start(s, H, 72, now, "root-1")',
        "the root-ca file and root-dev",
        "hv(vmid=101, node='pve1')",
        "local-zfs:vm-101-disk-0 and vzdump-lxc-101-2026_11_26",
        "VM 512 MiB and VM 2048MB",
        "VM 192.0.2.10",
        "VM42 and 3 VMs in 2026",
    ],
)
def test_ordinary_text_is_clean(tmp_path, text):
    assert line_hits(tmp_path, text) == []


def test_file_name_is_checked():
    assert name_hits("notes-" + SESSION + ".md", [])


def test_name_rule_modes():
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"
    text = f"{SESSION}\n{secret}\ndeny-me\n"

    def lines(mode):
        return [h.line for h in scan_text(text, ["deny-me"], "x", name_rules=mode)]

    assert lines("with") == [1, 2, 3]
    assert lines("without") == [2, 3]
    assert lines("only") == [1]


def test_mode_option_is_for_stdin_only():
    argv = [sys.executable, "-m", "tools.leak_gate", "--name-rules", "without", "README.md"]
    r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, check=False)
    assert r.returncode == 2 and "needs --stdin" in r.stderr


def test_commit_msg_refuses_a_session_name(repo, env):  # noqa: F811
    r = commit_msg(repo, env, "fix: tidy, reviewed by " + SESSION)
    assert r.returncode == 1 and "session name" in r.stdout + r.stderr


def _hooks_with_base(tmp_path, repo, base):  # noqa: F811
    """A copy of the hooks and the gate whose base commit is `base`."""
    top = tmp_path / "gate"
    shutil.copytree(HOOKS, top / ".githooks")
    shutil.copytree(ROOT / "tools", top / "tools", ignore=shutil.ignore_patterns("__pycache__"))
    hook = top / ".githooks" / "pre-push"
    text, n = re.subn(
        r"(?m)^NAME_RULES_BASE=[0-9a-f]{40}$", f"NAME_RULES_BASE={base}", hook.read_text()
    )
    assert n == 1, "the hook holds one full base commit id"
    hook.write_text(text)
    git(repo, "config", "core.hooksPath", str(top / ".githooks"))
    return hook


def test_old_public_names_do_not_block_a_push_and_new_ones_do(tmp_path, repo, env, bare):  # noqa: F811
    old = quick_commit(repo, env, "a.txt", "like " + GUEST + "\n", msg="by " + SESSION)
    git(repo, "branch", "-M", "main", env=env)
    _hooks_with_base(tmp_path, repo, old)
    quick_commit(repo, env, "a.txt", "clean\n", msg="reword")
    # an empty remote: the whole history goes, and the names up to the base are let through
    r = push(repo, env, "main")
    assert r.returncode == 0, r.stdout + r.stderr
    _tag(repo, env, "v1", "main", "clean notes")
    r = push(repo, env, "refs/tags/v1")
    assert r.returncode == 0, r.stdout + r.stderr

    quick_commit(repo, env, "b.txt", "x\n", msg="by " + SESSION)
    r = push(repo, env, "main")
    assert r.returncode != 0 and "session name" in r.stdout + r.stderr
    git(repo, "reset", "-q", "--hard", "HEAD~1", env=env)
    quick_commit(repo, env, "b.txt", "on " + GUEST + "\n", msg="x")
    r = push(repo, env, "main")
    assert r.returncode != 0 and "container id" in r.stdout + r.stderr
    git(repo, "reset", "-q", "--hard", "HEAD~1", env=env)
    _tag(repo, env, "v2", "main", "by " + SESSION)
    r = push(repo, env, "refs/tags/v2")
    assert r.returncode != 0 and "session name" in r.stdout + r.stderr


def test_the_base_exempts_nothing_from_the_other_rules(tmp_path, repo, env, bare):  # noqa: F811
    old = quick_commit(repo, env, "a.txt", "ok\n", msg="note secret-host here")
    git(repo, "branch", "-M", "main", env=env)
    _hooks_with_base(tmp_path, repo, old)
    r = push(repo, env, "main")
    assert r.returncode != 0 and "denylist entry" in r.stdout + r.stderr


def test_without_the_base_commit_every_name_is_checked(repo, env):  # noqa: F811
    sha = quick_commit(repo, env, "a.txt", "ok\n", msg="by " + SESSION)
    r = subprocess.run(
        ["sh", str(HOOKS / "pre-push"), "origin", "none"],
        cwd=repo,
        env=env,
        input=f"refs/heads/main {sha} refs/heads/main {ZERO}\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 1 and "session name" in r.stdout


def test_the_hook_names_no_session_or_guest():
    text = (Path(HOOKS) / "pre-push").read_text()
    assert scan_text(text, [], "pre-push") == []
