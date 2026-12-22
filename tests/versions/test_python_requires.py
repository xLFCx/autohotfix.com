# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`Requires-Python` read as pip reads it (decision 0001, amended 2026-12-22)."""

import pytest

from autohotfix.versions.python_requires import admits


@pytest.mark.parametrize(
    "spec, yes",
    [
        (None, True), ("", True), (">=3.11", True), (">=3.11.2", True), (">=3.12", False),
        (">3.11", True), (">3.11.2", False), ("<3.12", True), ("<3.11", False),
        ("<=3.11", False), ("<=3.11.2", True), ("~=3.8", True), ("~=3.11.0", True),
        ("~=3.10.0", False), ("~=4.0", False), ("==3.11.*", True), ("==3.1.*", False),
        ("==3.11.2", True), ("==3.11", False), ("===3.11.2", True), ("!=3.11.*", False),
        (">=2.7, !=3.0.*, !=3.1.*, <4", True), (">=3.8,<3.11", False), (">=3.12.0rc1", False),
        (">=3.12,", False), ("==3.11.2.*", True), ("==3.11.2.0.*", True),
        # pip ignores a specifier it cannot parse
        (">=3.12.*", True), ("3.12", True), (">=x", True), (">=3.12, junk", True), ("~=3", True),
        (">=3.12+x", True),
    ],
)  # fmt: skip
def test_admits_3_11_2(spec, yes):
    assert admits(spec, "3.11.2") is yes


@pytest.mark.parametrize("python", ["", "3.11", "3.11.2rc1", "x"])
def test_a_python_version_of_another_shape_raises(python):
    with pytest.raises(ValueError):
        admits(">=3", python)
