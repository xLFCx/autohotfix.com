# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The README's hand-written next config version (final review I2) loads through the real
loader, so the documented example cannot rot."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from autohotfix.config.write import load_live

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "docs" / "examples" / "config-next-version.json"


def test_example_loads_as_the_live_version(tmp_path):
    d = tmp_path / "cfg"
    d.mkdir(mode=0o700)
    n = json.loads(EXAMPLE.read_text())["version"]
    shutil.copyfile(EXAMPLE, d / f"v{n}.json")
    os.chmod(d / f"v{n}.json", 0o600)  # README step 2: readable only by you
    got, cfg = load_live(d)
    assert got == n == 2
    (conn,) = cfg.hypervisors
    assert (conn.id, conn.kind) == ("lab", "proxmox")
    (host,) = cfg.hosts
    assert host.approved and host.id == "h_1a2b3c4d" and host.addr == "192.0.2.10"


def test_readme_points_at_the_example_and_its_steps():
    """decision 0060: the README's steps are `proposals add` + `approve`; a hand-written
    version still loads, and the token secret file is still placed by hand."""
    readme = (ROOT / "docs" / "reference" / "onboarding.md").read_text()
    assert "docs/examples/config-next-version.json" in readme
    assert "Writing the next config version by hand" not in readme
    for step in ("proposals add", "hypervisors[lab]", "hosts[h_1a2b3c4d].approved",
                 "proposals approve", "D/proxmox-<id>.token", "by hand",
                 "A hand-written version still loads", '"approved_by"', '"approved_at"',
                 "proposals reject", "discovered list", "cp -n"):  # fmt: skip
        assert step in readme, step
