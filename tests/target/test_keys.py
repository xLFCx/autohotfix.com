# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Which key reaches a host: `--key` or the per-host `<keys_dir>/host-<id>.key` (decision
0053 r5); a missing per-host key is TargetUnreachable, i.e. did_not_run (decision 0021)."""

from __future__ import annotations

from pathlib import Path

import pytest

from autohotfix.target.keys import key_file, key_for
from autohotfix.target.runner import TargetUnreachable
from tests.target.test_runner import make_host


def test_keys_dir_resolves_host_file(tmp_path):
    host = make_host()
    (tmp_path / f"host-{host.id}.key").write_text("k")
    assert key_for(host, None, tmp_path) == tmp_path / f"host-{host.id}.key"


def test_one_key_is_used_as_given(tmp_path):
    assert key_for(make_host(), tmp_path / "k", None) == tmp_path / "k"


def test_missing_per_host_key_is_target_unreachable(tmp_path):
    """decision 0021: no key means nothing was sent: the engine reads it as did_not_run."""
    host = make_host()
    with pytest.raises(TargetUnreachable) as e:
        key_for(host, None, tmp_path)
    assert e.value.host_id == host.id
    assert e.value.stderr == f"no key for host {host.id} in {tmp_path}"


def test_symlinked_key_is_returned_for_the_mode_checks(tmp_path):
    """A symlink is not "missing": the key checks at the use site refuse it by name."""
    host = make_host()
    (tmp_path / f"host-{host.id}.key").symlink_to(tmp_path / "nowhere")
    assert key_for(host, None, tmp_path) == tmp_path / f"host-{host.id}.key"


@pytest.mark.parametrize(("key", "kd"), [(None, None), (Path("k"), Path("d"))])
def test_exactly_one_source(key, kd):
    with pytest.raises(ValueError):
        key_for(make_host(), key, kd)


@pytest.mark.parametrize("bad", ["../x", "a/b", "", "-x"])
def test_key_file_refuses_a_bad_id(tmp_path, bad):
    with pytest.raises(ValueError):
        key_file(tmp_path, bad)
