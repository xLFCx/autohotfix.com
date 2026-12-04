# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import subprocess
import sys
from pathlib import Path

import pytest

from tools.leak_gate import scan, scan_text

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


# -- prefixed IPs (lookarounds, not \b) -------------------------------------------


def test_digit_or_letter_prefixed_private_ip_is_hit(tmp_path):
    f = tmp_path / "a.txt"
    a = ip("10", "1", "2", "3")
    f.write_text(f"x{a}\n_{a}\nhost{a}:22\n")
    assert [h.line for h in scan([f], [])] == [1, 2, 3]


def test_sentence_final_private_ip_is_hit(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text(f"server at {ip('192', '168', '1', '5')}.\n")
    assert len(scan([f], [])) == 1


def test_longer_dotted_numbers_not_split_into_an_ip(tmp_path):
    f = tmp_path / "a.txt"
    # a 5-part version string / OID must not yield a 4-part sub-match
    f.write_text("1.10.0.0.9\n")
    assert scan([f], []) == []


# -- binary (NUL) files are reported, text-like ones are did-not-run ---------------


def test_binary_file_reported_on_stderr(tmp_path):
    f = tmp_path / "img.png"
    f.write_bytes(b"\x89PNG\x00\x00" + ip("10", "0", "0", "1").encode())
    r = run_cli(str(f))
    assert r.returncode == 0
    assert f"{f}: skipped (binary)" in r.stderr


@pytest.mark.parametrize("ext", [".py", ".md", ".txt", ".json", ".yaml", ".sh", ".html", ".ts"])
def test_binary_text_like_file_is_did_not_run(tmp_path, ext):
    f = tmp_path / f"utf16{ext}"
    f.write_bytes(("addr " + ip("10", "0", "0", "1")).encode("utf-16"))
    r = run_cli(str(f))
    assert r.returncode == 2
    assert f"{f}: skipped (binary)" in r.stderr


IMAGE_PATHS = (
    "/etc/inittab",
    "/etc/init.d/autohotfix-board",
    "/etc/conf.d/autohotfix-board",
    "/etc/crontabs/autohotfix",
    "/etc/network/interfaces",
    "/etc/udhcpc/udhcpc.conf",
    "/etc/nginx/http.d/autohotfix.conf",
    "/etc/hostname",
    "/etc/fstab",
    "/etc/apk/repositories",
    "/etc/motd",
    "/etc/resolv.conf",
    "/run/autohotfix",
)


@pytest.mark.parametrize("path", IMAGE_PATHS)
def test_image_paths_allowed(path):
    assert scan_text(f"the image keeps {path} here\n", [], "a.txt") == []


# Built from parts so this file's own scan stays clean.
OTHER_PATHS = tuple(
    "/".join(("", *parts))
    for parts in (
        ("etc", "shadow"),
        ("etc", "conf.d", "sshd"),
        ("etc", "hostname-evil", "x"),
        ("etc", "crontab"),
        ("etc", "network", "if-up.d", "x"),
        ("etc", "apkx", "y"),
        ("root", "autohotfix-private", "x"),
    )
)


@pytest.mark.parametrize("path", OTHER_PATHS)
def test_other_paths_still_flagged(path):
    hits = scan_text(f"see {path} for details\n", [], "a.txt")
    assert [h.reason for h in hits] == ["absolute path outside the appliance's own locations"]
