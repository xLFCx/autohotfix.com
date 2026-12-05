# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Packaging: every package under autohotfix/ ships in the wheel (final review I1).

An explicit `packages = [...]` list silently drops a new subpackage; package discovery with
`include = ["autohotfix*"]` cannot. setuptools is not a runtime or dev dependency, so the
checks run it in a subprocess of the first Python that has it, and skip when none does.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = ROOT / "pyproject.toml"


def _run(argv, **kw):
    return subprocess.run(argv, check=False, capture_output=True, **kw)


def _setuptools_python() -> str | None:
    for exe in (sys.executable, shutil.which("python3")):
        if not exe:
            continue
        rc = _run([exe, "-c", "import setuptools"]).returncode
        if rc == 0:
            return exe
    return None


def _walked() -> set[str]:
    out = set()
    for init in (ROOT / "autohotfix").rglob("__init__.py"):
        if "__pycache__" in init.parts:
            continue
        out.add(".".join(init.parent.relative_to(ROOT).parts))
    return out


def test_pyproject_uses_discovery_not_an_explicit_list():
    st = tomllib.loads(PYPROJECT.read_text())["tool"]["setuptools"]
    assert "packages" not in st or isinstance(st["packages"], dict), "explicit packages list"
    assert st["packages"]["find"]["include"] == ["autohotfix*"]
    assert st["package-data"]["autohotfix.state"] == ["migrations/*.sql"]


def test_discovery_finds_every_package_on_disk():
    exe = _setuptools_python()
    if exe is None:
        pytest.skip("no Python with setuptools available")
    find = tomllib.loads(PYPROJECT.read_text())["tool"]["setuptools"]["packages"]["find"]
    code = (
        "import json, sys, setuptools; "
        "print(json.dumps(setuptools.find_packages(where=sys.argv[1], "
        "include=json.loads(sys.argv[2]))))"
    )
    out = subprocess.run(
        [exe, "-c", code, str(ROOT), json.dumps(find["include"])],
        capture_output=True,
        check=True,
        text=True,
    ).stdout
    found = set(json.loads(out))
    walked = _walked()
    assert {"autohotfix.target", "autohotfix.lanes.pip", "autohotfix.pickup"} <= walked
    assert found == walked


def test_offline_wheel_build_imports_cli(tmp_path):
    exe = _setuptools_python()
    if exe is None:
        pytest.skip("no Python with setuptools available")
    if _run([exe, "-m", "pip", "--version"]).returncode != 0:
        pytest.skip("no pip for that Python")
    if _run([exe, "-c", "import wheel"]).returncode != 0:
        pytest.skip("no wheel package for an offline build")
    src = tmp_path / "src"
    ignore = shutil.ignore_patterns("__pycache__", ".venv", ".git", ".superpowers", "*.db")
    shutil.copytree(ROOT, src, ignore=ignore)
    dist = tmp_path / "dist"
    res = _run(
        [exe, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--no-index",
         "-q", "-w", str(dist), str(src)],
        text=True,
    )  # fmt: skip
    if res.returncode != 0:
        pytest.skip(f"offline wheel build not possible here: {res.stderr.strip()[-200:]}")
    (whl,) = dist.glob("autohotfix-*.whl")
    site = tmp_path / "site"
    with zipfile.ZipFile(whl) as z:
        z.extractall(site)
        names = z.namelist()
    assert any(n.startswith("autohotfix/state/migrations/") and n.endswith(".sql") for n in names)
    code = "import autohotfix.cli, autohotfix.pickup.run, autohotfix.lanes.pip; print('ok')"
    out = _run(
        [sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(site)!r}); {code}"],
        text=True,
        cwd=tmp_path,
    )
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr


def test_console_script_resolves_to_the_cli_main():
    """p27 G5 I: `pip install .` gives an `autohotfix` command: [project.scripts] names a
    callable that imports, and the build backend is declared (no legacy setup.py fallback)."""
    import importlib

    from autohotfix import cli

    doc = tomllib.loads(PYPROJECT.read_text())
    assert doc["build-system"]["build-backend"] == "setuptools.build_meta"
    assert any(r.startswith("setuptools") for r in doc["build-system"]["requires"])
    target = doc["project"]["scripts"]["autohotfix"]
    mod, _, attr = target.partition(":")
    fn = getattr(importlib.import_module(mod), attr)
    assert fn is cli.main
    meta = doc["project"]
    assert meta["readme"] == "README.md" and (ROOT / meta["readme"]).is_file()
    assert meta["authors"] and set(meta["urls"]) >= {"Homepage", "Source"}
