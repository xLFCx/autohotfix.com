# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The lab test's own helpers, tested without a lab (final review M10): the precheck's import
name, and restore errors that are reported even when the test body raised."""

from __future__ import annotations

import pytest

from tests.lab.test_change_lab import _body_then_restore, _import_name


@pytest.mark.parametrize(
    "pkg, mod",
    [
        ("idna==3.7", "idna"),
        ("Example-Pkg==1.0", "example_pkg"),
        ("example.pkg==1.0", "example_pkg"),
        ("example__pkg==2", "example_pkg"),
    ],
)
def test_import_name_is_the_normalised_name_with_underscores(pkg, mod):
    assert _import_name(pkg) == mod


def test_body_error_and_restore_errors_are_both_reported():
    def body():
        raise AssertionError("case A failed")

    with pytest.raises(pytest.fail.Exception) as ei:
        _body_then_restore(body, lambda: ["pip: rc 1"])
    msg = str(ei.value)
    assert "case A failed" in msg and "pip: rc 1" in msg
    assert isinstance(ei.value.__cause__, AssertionError)


def test_body_error_alone_is_raised_as_is():
    def body():
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        _body_then_restore(body, list)


def test_restore_runs_once_and_its_errors_fail_a_passing_body():
    ran = []

    def restore():
        ran.append(1)
        return ["manifest: rc 1"]

    with pytest.raises(pytest.fail.Exception, match="manifest: rc 1"):
        _body_then_restore(lambda: None, restore)
    assert ran == [1]


def test_restore_that_raises_is_a_restore_error():
    def restore():
        raise OSError("ssh down")

    with pytest.raises(pytest.fail.Exception, match="OSError: ssh down"):
        _body_then_restore(lambda: None, restore)


def test_interrupt_keeps_its_type_and_carries_the_restore_errors():
    def body():
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt) as ei:
        _body_then_restore(body, lambda: ["unit: not active"])
    assert any("unit: not active" in n for n in getattr(ei.value, "__notes__", []))


def test_clean_body_and_restore_pass():
    _body_then_restore(lambda: None, list)


def test_key_copy_is_created_0600_and_never_replaces(tmp_path):
    """T9: the lab key copy is born 0600 (no window with the umask's mode), O_EXCL."""
    import os
    import stat

    from tests.lab.test_change_lab import copy_key_0600

    src = tmp_path / "src"
    src.write_bytes(b"KEY")
    old = os.umask(0)
    try:
        copy_key_0600(src, tmp_path / "dst")
    finally:
        os.umask(old)
    assert (tmp_path / "dst").read_bytes() == b"KEY"
    assert stat.S_IMODE((tmp_path / "dst").stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        copy_key_0600(src, tmp_path / "dst")
