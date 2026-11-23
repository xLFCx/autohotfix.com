# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import subprocess
import sys
from pathlib import Path

from tools.leak_gate import scan

ROOT = Path(__file__).resolve().parent.parent


def ip(*parts: str) -> str:
    # Built at runtime so no private-IP literal sits in a tracked file.
    return ".".join(parts)


def run_cli(*args: str):
    return subprocess.run(
        [sys.executable, "-m", "tools.leak_gate", *args],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )


def test_private_ip_is_hit(tmp_path):
    f = tmp_path / "a.py"
    f.write_text(f'addr = "{ip("10", "0", "0", "28")}"\n')
    hits = scan([f], [])
    assert len(hits) == 1
    assert "private IPv4" in hits[0].reason
    assert hits[0].line == 1


def test_other_private_ranges_are_hits(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text(
        "\n".join(
            [ip("172", "20", "1", "1"), ip("192", "168", "1", "1"), ip("100", "64", "0", "1")]
        )
    )
    assert len(scan([f], [])) == 3


def test_doc_range_ip_is_clean(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("a = '192.0.2.10'\nb = '203.0.113.5'\nc = '198.51.100.7'\n")
    assert scan([f], []) == []


def test_denylist_literal_is_hit(tmp_path):
    f = tmp_path / "a.md"
    f.write_text("see Secret-Host.lan\n")
    hits = scan([f], ["secret-host"])
    assert len(hits) == 1 and hits[0].line == 1


def test_ntfy_non_example_host_is_hit(tmp_path):
    f = tmp_path / "a.md"
    bad = "ntfy." + "corp.test"
    f.write_text(f"curl https://{bad}/x\ncurl https://ntfy.example.lan/x\n")
    hits = scan([f], [])
    assert [h.line for h in hits] == [1]


def test_unreadable_denylist_is_did_not_run(tmp_path):
    (tmp_path / "a.txt").write_text("x\n")
    assert run_cli("--denylist", "/nonexistent", str(tmp_path / "a.txt")).returncode == 2


def test_no_files_is_did_not_run(tmp_path):
    assert run_cli(str(tmp_path)).returncode == 2


def test_cli_exit_codes(tmp_path):
    clean = tmp_path / "c.txt"
    clean.write_text("hello\n")
    assert run_cli(str(clean)).returncode == 0
    dirty = tmp_path / "d.txt"
    dirty.write_text(ip("10", "1", "2", "3") + "\n")
    r = run_cli(str(dirty))
    assert r.returncode == 1
    assert f"{dirty}:1:" in r.stdout


def test_repo_itself_is_clean():
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    files = [ROOT / p for p in out if (ROOT / p).is_file()]
    assert files
    assert scan(files, []) == []
