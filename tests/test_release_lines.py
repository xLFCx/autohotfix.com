# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""tools/release_lines.py: the lines in the docs that name the current release.

`check` against the real tree pins the line list to pyproject's version; `bump` runs on copies
in tmp_path and never touches the repo.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from tools import release_lines

REPO = Path(__file__).resolve().parents[1]


def pyproject_version() -> str:
    with open(REPO / "pyproject.toml", "rb") as f:
        return tomllib.load(f)["project"]["version"]


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "docs").mkdir()
    shutil.copy2(REPO / "README.md", tmp_path / "README.md")
    shutil.copy2(REPO / "docs" / "install.md", tmp_path / "docs" / "install.md")
    return tmp_path


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "tools.release_lines", *args],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )


def test_lines_match_pyproject_version() -> None:
    v = pyproject_version()
    assert release_lines.main(["check", v, "--root", str(REPO)]) == 0
    assert release_lines.main(["check", "9.9.9", "--root", str(REPO)]) == 1


def test_line_list_is_pinned() -> None:
    assert [(p, n) for p, n, _ in release_lines.LINES] == [
        ("README.md", "readme-status"),
        ("docs/install.md", "install-tag-example"),
        ("docs/install.md", "install-current"),
        ("docs/install.md", "install-version-example"),
    ]


def test_bump_rewrites_every_line(tree: Path) -> None:
    old = pyproject_version()
    assert release_lines.main(["bump", old, "7.8.9", "--root", str(tree)]) == 0
    readme = (tree / "README.md").read_text()
    install = (tree / "docs" / "install.md").read_text()
    assert "Status: 7.8.9, the current release" in readme
    assert "(for example `v7.8.9`)" in install
    assert "The current release is 7.8.9." in install
    assert "for example `7.8.9`):" in install
    assert release_lines.main(["check", "7.8.9", "--root", str(tree)]) == 0
    assert release_lines.main(["check", old, "--root", str(tree)]) == 1


def test_bump_leaves_screenshot_and_console_lines(tree: Path) -> None:
    old = pyproject_version()
    before = (tree / "docs" / "install.md").read_text().splitlines()
    assert release_lines.main(["bump", old, "7.8.9", "--root", str(tree)]) == 0
    after = (tree / "docs" / "install.md").read_text().splitlines()
    assert len(before) == len(after)
    changed = [i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]
    assert len(changed) == 3

    # The screenshot caption and console line name the version the picture was TAKEN on, which
    # need not be the current one after an automatic release: bump must leave them byte-identical.
    def kept(lines: list[str]) -> list[str]:
        return [
            line
            for line in lines
            if line.startswith("![The autohotfix.com download page for") or " - appliance" in line
        ]

    assert kept(before) and kept(after) == kept(before)
    readme_b = (REPO / "README.md").read_text().splitlines()
    readme_a = (tree / "README.md").read_text().splitlines()
    assert sum(a != b for a, b in zip(readme_b, readme_a, strict=True)) == 1


def test_bump_refuses_when_a_line_is_missing_and_writes_nothing(tree: Path) -> None:
    old = pyproject_version()
    install = tree / "docs" / "install.md"
    install.write_text(install.read_text().replace(f"The current release is {old}.", "Gone."))
    snap = {p: p.read_bytes() for p in (tree / "README.md", install)}
    assert release_lines.main(["bump", old, "7.8.9", "--root", str(tree)]) == 1
    assert {p: p.read_bytes() for p in snap} == snap


def test_bump_refuses_a_duplicate_line_and_writes_nothing(tree: Path) -> None:
    old = pyproject_version()
    readme = tree / "README.md"
    readme.write_text(readme.read_text() + f"\nStatus: {old}, the current release again.\n")
    snap = {p: p.read_bytes() for p in (readme, tree / "docs" / "install.md")}
    assert release_lines.main(["bump", old, "7.8.9", "--root", str(tree)]) == 1
    assert {p: p.read_bytes() for p in snap} == snap


def test_bump_refuses_when_old_is_not_current(tree: Path) -> None:
    snap = (tree / "README.md").read_bytes()
    assert release_lines.main(["bump", "0.0.1", "7.8.9", "--root", str(tree)]) == 1
    assert (tree / "README.md").read_bytes() == snap


@pytest.mark.parametrize("bad", ["1.2", "v1.2.3", "1.2.3-rc1", ""])
def test_refuses_a_malformed_version(tree: Path, bad: str) -> None:
    assert release_lines.main(["check", bad, "--root", str(tree)]) == 1
    assert release_lines.main(["bump", pyproject_version(), bad, "--root", str(tree)]) == 1


def test_missing_file_did_not_run(tmp_path: Path) -> None:
    assert release_lines.main(["check", "1.2.3", "--root", str(tmp_path)]) == 2


def test_cli_names_the_mismatch() -> None:
    p = run("check", "9.9.9")
    assert p.returncode == 1
    assert re.search(r"readme-status", p.stderr)
    p = run("check", pyproject_version())
    assert p.returncode == 0, p.stderr
