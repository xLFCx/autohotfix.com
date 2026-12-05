# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Root's one way to touch what the board can write (decision 0078 r4, amended 2026-12-05;
launch review B4 / r9 C1, I1): never follows a link, never blocks, never reads unbounded."""

from __future__ import annotations

import os
import stat
import threading
from pathlib import Path

import pytest

from autohotfix.appliance import rootio


def _bounded(fn, *args, limit: float = 2.0, **kw):
    """Run `fn` in a thread; fail (not hang) when it does not return within `limit` seconds."""
    box: dict = {}

    def go():
        try:
            box["v"] = fn(*args, **kw)
        except BaseException as e:  # noqa: BLE001 - handed back to the test
            box["e"] = e

    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(limit)
    assert not t.is_alive(), f"{fn.__name__} still blocked after {limit} s"
    if "e" in box:
        raise box["e"]
    return box["v"]


def test_read_file_plain(tmp_path):
    p = tmp_path / "a.json"
    p.write_bytes(b'{"x": 1}')
    assert rootio.read_file(p) == b'{"x": 1}'
    assert rootio.read_file(tmp_path / "missing") is None


def test_read_file_fifo_is_unreadable_fast(tmp_path):
    p = tmp_path / "job-x.json"
    os.mkfifo(p)
    with pytest.raises(rootio.Unreadable):
        _bounded(rootio.read_file, p)


def test_read_file_never_follows_a_link(tmp_path):
    target = tmp_path / "t"
    target.write_text("secret")
    for name, to in (("l1", target), ("l2", Path("/dev/zero")), ("l3", tmp_path / "nope")):
        os.symlink(to, tmp_path / name)
        with pytest.raises(rootio.Unreadable):
            _bounded(rootio.read_file, tmp_path / name)


def test_read_file_directory_and_oversize_are_unreadable(tmp_path):
    (tmp_path / "d").mkdir()
    with pytest.raises(rootio.Unreadable):
        rootio.read_file(tmp_path / "d")
    big = tmp_path / "big"
    big.write_bytes(b"x" * (rootio.CAP + 1))
    with pytest.raises(rootio.Unreadable):
        rootio.read_file(big)
    exact = tmp_path / "exact"
    exact.write_bytes(b"y" * rootio.CAP)
    assert rootio.read_file(exact) == b"y" * rootio.CAP
    with pytest.raises(rootio.Unreadable):
        rootio.read_file(exact, cap=10)


def test_read_file_relative_to_a_dir_fd(tmp_path):
    (tmp_path / "f").write_text("ok")
    fd = rootio.open_dir(tmp_path)
    try:
        assert rootio.read_file("f", dir_fd=fd) == b"ok"
        os.mkfifo(tmp_path / "p")
        with pytest.raises(rootio.Unreadable):
            _bounded(rootio.read_file, "p", dir_fd=fd)
    finally:
        os.close(fd)


def test_open_dir_refuses_a_link_a_file_another_device_and_another_owner(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    os.symlink(real, tmp_path / "link")
    (tmp_path / "file").write_text("")
    for p in (tmp_path / "link", tmp_path / "file"):
        with pytest.raises(rootio.Unsafe):
            rootio.open_dir(p)
    st = os.stat(real)
    os.close(rootio.open_dir(real, dev=st.st_dev, owners=(st.st_uid,)))
    with pytest.raises(rootio.Unsafe, match="another filesystem"):
        rootio.open_dir(real, dev=st.st_dev + 1)
    with pytest.raises(rootio.Unsafe, match="owned by"):
        rootio.open_dir(real, owners=(st.st_uid + 12345,))
    assert rootio.open_dir_or_none(tmp_path / "missing") is None


def test_write_at_is_atomic_exclusive_and_sets_mode(tmp_path):
    fd = rootio.open_dir(tmp_path)
    try:
        rootio.write_at(fd, "patch.json", b"one\n", 0o640)
        assert (tmp_path / "patch.json").read_bytes() == b"one\n"
        assert stat.S_IMODE(os.lstat(tmp_path / "patch.json").st_mode) == 0o640
        # a link planted at the final name is replaced, never written through
        (tmp_path / "patch.json").unlink()
        victim = tmp_path / "victim"
        victim.write_text("keep")
        os.symlink(victim, tmp_path / "patch.json")
        rootio.write_at(fd, "patch.json", b"two\n", 0o640)
        assert victim.read_text() == "keep"
        assert not (tmp_path / "patch.json").is_symlink()
        assert (tmp_path / "patch.json").read_bytes() == b"two\n"
        assert sorted(p.name for p in tmp_path.iterdir()) == ["patch.json", "victim"]
    finally:
        os.close(fd)


def test_printable_strips_controls_and_caps():
    raw = "ok\x1b[2J\x1b[HClaim code: AAAA-AAAA\x07\x7f\x9b31m\u202ex\ttab\nnl"
    out = rootio.printable(raw, 200)
    assert all(c.isprintable() for c in out)
    assert "\x1b" not in out and "\x9b" not in out and "\x7f" not in out and "\u202e" not in out
    assert out.startswith("ok[2J[HClaim code")
    assert rootio.printable("x" * 500, 40) == "x" * 37 + "..."
    assert rootio.printable("  a \n b  ", 40) == "a b"
