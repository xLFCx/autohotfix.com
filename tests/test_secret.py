# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The shared secret-file reader: 0600, regular, ours, one line (decisions 0044, 0050)."""

import os

import pytest

from autohotfix._secret import SecretProblem, read_secret_file

SECRET = "s3nt1nel-NOTIFY-0123"


def _put(p, text=SECRET + "\n", mode=0o600):
    p.write_text(text)
    p.chmod(mode)
    return p


def test_reads_one_line(tmp_path):
    """decision 0044: the text without its trailing newline."""
    assert read_secret_file(_put(tmp_path / "x.secret")) == SECRET


@pytest.mark.parametrize(
    ("text", "mode", "why"),
    [
        (SECRET, 0o644, "0644"),
        ("", 0o600, "empty"),
        (SECRET + "\nmore\n", 0o600, "one line"),
        (" " + SECRET, 0o600, "whitespace"),
    ],
)
def test_problems_name_path_and_rule_not_text(tmp_path, text, mode, why):
    """decision 0050: a problem names the path and the rule, never any of the contents."""
    p = _put(tmp_path / "x.secret", text, mode)
    with pytest.raises(SecretProblem) as e:
        read_secret_file(p)
    assert why in str(e.value) and str(p) in str(e.value) and SECRET not in str(e.value)


def test_missing_and_symlink(tmp_path):
    """decision 0050: a missing file and a symlink are refused."""
    with pytest.raises(SecretProblem, match="missing"):
        read_secret_file(tmp_path / "nope.secret")
    real = _put(tmp_path / "real.secret")
    link = tmp_path / "link.secret"
    os.symlink(real, link)
    with pytest.raises(SecretProblem, match="not a regular file"):
        read_secret_file(link)


def test_hypervisor_secret_uses_the_shared_reader():
    """decision 0044: the hypervisor reader and the notify reader are one implementation."""
    from autohotfix.hypervisor import secret as hv

    assert hv.SecretProblem is SecretProblem
