# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Per-host writer lock (decision 0032)."""

from __future__ import annotations

import errno
import fcntl
import os
import stat

import pytest

from autohotfix.state.lock import LockTimeout, host_lock


class _Time:
    def __init__(self):
        self.t = 0.0
        self.slept = []

    def clock(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


def test_busy_lock_times_out_after_polling(tmp_path):
    state = tmp_path / "state.db"
    tm = _Time()
    inner = host_lock(state, "web1", timeout_s=1, sleep=tm.sleep, clock=tm.clock)
    with host_lock(state, "web1"), pytest.raises(LockTimeout), inner:
        pytest.fail("must not enter")
    assert tm.slept == [0.5, 0.5]


def test_other_host_is_not_blocked(tmp_path):
    state = tmp_path / "state.db"
    with host_lock(state, "web1"), host_lock(state, "web2", timeout_s=0):
        pass


def test_modes(tmp_path):
    state = tmp_path / "state.db"
    with host_lock(state, "web1"):
        d = tmp_path / "state.db.locks"
        assert stat.S_IMODE(d.stat().st_mode) == 0o700
        assert stat.S_IMODE((d / "web1.lock").stat().st_mode) == 0o600


@pytest.mark.parametrize("bad", ["../x", "", "a/b", ".hidden", "x" * 65, "a b"])
def test_bad_host_id_is_value_error_and_creates_nothing(tmp_path, bad):
    state = tmp_path / "state.db"
    with pytest.raises(ValueError), host_lock(state, bad):
        pass
    assert not (tmp_path / "state.db.locks").exists()


def test_released_after_exception_and_on_exit(tmp_path):
    state = tmp_path / "state.db"
    with pytest.raises(RuntimeError), host_lock(state, "web1"):
        raise RuntimeError("boom")
    fd = os.open(tmp_path / "state.db.locks" / "web1.lock", os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # raises if still held
    finally:
        os.close(fd)


def test_a_symlink_to_the_same_state_db_takes_the_same_lock(tmp_path):
    """Final review I3: the lock is keyed on the resolved state path, not the path as typed."""
    real = tmp_path / "data" / "state.db"
    real.parent.mkdir()
    real.write_bytes(b"")
    link = tmp_path / "link.db"
    link.symlink_to(real)
    dir_link = tmp_path / "datalink"
    dir_link.symlink_to(real.parent)
    for other in (link, dir_link / "state.db", tmp_path / "data" / ".." / "data" / "state.db"):
        with host_lock(real, "web1"), pytest.raises(LockTimeout), host_lock(other, "web1", 0):
            pytest.fail("must not enter")
    assert not (tmp_path / "link.db.locks").exists()


def test_lock_symlink_loop_is_oserror(tmp_path):
    """plan 16 (0032): a state path that loops on itself is OSError(ELOOP), not a RuntimeError."""
    loop = tmp_path / "loop.db"
    loop.symlink_to(loop)
    with pytest.raises(OSError, match="symlink loop") as ei, host_lock(loop, "web1"):
        pytest.fail("must not enter")
    assert ei.value.errno == errno.ELOOP
