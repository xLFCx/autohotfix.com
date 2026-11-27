# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The askpass helper and its session FIFO (decision 0053 r1 as amended 2026-11-27)."""

from __future__ import annotations

import os
import stat
import subprocess
import sys

import pytest

from autohotfix.importer import ImportRefused, askpass
from autohotfix.importer.channel import FifoChannel

ENV = {"PATH": "/usr/bin:/bin"}


def _fifo(tmp_path):
    p = tmp_path / "pw"
    os.mkfifo(p, 0o600)
    return p


def _helper(path, **kw):
    env = {**ENV, **({} if path is None else {"AHF_ASKPASS_FIFO": str(path)})}
    argv = [sys.executable, "-I", askpass.__file__, "Password: "]
    return subprocess.run(argv, check=False, env=env, capture_output=True, timeout=20, **kw)


def test_askpass_reads_fifo(tmp_path):
    """decision 0053 r1: the helper prints exactly the line waiting in the FIFO."""
    p = _fifo(tmp_path)
    w = os.open(p, os.O_RDWR | os.O_NONBLOCK)
    try:
        os.write(w, b"pw with spaces\n")
        r = _helper(p)
    finally:
        os.close(w)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"pw with spaces\n", b"")


def test_askpass_with_no_writer_exits_without_blocking(tmp_path):
    r = _helper(_fifo(tmp_path))
    assert (r.returncode, r.stdout, r.stderr) == (1, b"", b"")


def test_askpass_overlong_line_prints_nothing(tmp_path):
    p = _fifo(tmp_path)
    w = os.open(p, os.O_RDWR | os.O_NONBLOCK)
    try:
        os.write(w, b"x" * 5000)
        r = _helper(p)
    finally:
        os.close(w)
    assert (r.returncode, r.stdout) == (1, b"")


@pytest.mark.parametrize("path", [None, "relative/pw"])
def test_askpass_without_a_usable_path_exits_1(path):
    r = _helper(path)
    assert (r.returncode, r.stdout, r.stderr) == (1, b"", b"")


def test_askpass_refuses_a_regular_file(tmp_path):
    f = tmp_path / "pw"
    f.write_bytes(b"pw\n")
    r = _helper(f)
    assert (r.returncode, r.stdout) == (1, b"")


def test_launcher_runs_the_helper_end_to_end():
    """The launcher ssh execs (one path, no word-splitting) runs the helper on the FIFO."""
    ch = FifoChannel()
    try:
        env, fds = ch.prepare(bytearray(b"pw-e2e"))
        assert fds == ()
        r = subprocess.run(
            [env["SSH_ASKPASS"], "Password: "],
            check=False,
            env={**ENV, **env},
            capture_output=True,
            timeout=20,
        )
        ch.finish()
    finally:
        ch.close()
    assert (r.returncode, r.stdout) == (0, b"pw-e2e\n")


def test_channel_layout_and_modes():
    ch = FifoChannel()
    try:
        d, launcher, fifo = ch.dir, ch.launcher, ch.fifo
        assert stat.S_IMODE(d.stat().st_mode) == 0o700
        assert stat.S_IMODE(launcher.stat().st_mode) == 0o700
        assert stat.S_ISFIFO(fifo.stat().st_mode) and stat.S_IMODE(fifo.stat().st_mode) == 0o600
        assert sorted(x.name for x in d.iterdir()) == sorted([launcher.name, fifo.name])
        text = launcher.read_text()
        assert text.startswith("#!/bin/sh\nexec ") and text.count("\n") == 2
        assert " -I " in text and askpass.__file__ in text
    finally:
        ch.close()
    assert not d.exists()
    ch.close()  # idempotent


def test_unread_fifo_is_discarded_and_never_blocks():
    """A write that ssh never asks for (e.g. a host-key refusal before any prompt) sits in
    the kernel buffer; finish() discards it, so the next call carries exactly one copy."""
    ch = FifoChannel()
    try:
        ch.prepare(bytearray(b"first"))
        ch.finish()  # nobody read it
        r = os.open(ch.fifo, os.O_RDONLY | os.O_NONBLOCK)
        try:
            assert os.read(r, 4096) == b""  # empty, and no writer left
        finally:
            os.close(r)
        ch.prepare(bytearray(b"second"))
        r = os.open(ch.fifo, os.O_RDONLY | os.O_NONBLOCK)
        try:
            assert os.read(r, 4096) == b"second\n"
        finally:
            os.close(r)
        ch.finish()
    finally:
        ch.close()


@pytest.mark.parametrize("bad", [b"a\nb", b"a\rb", b"a\0b", b"", b"x" * 4096])
def test_password_with_line_break_or_too_long_refused(bad):
    ch = FifoChannel()
    try:
        with pytest.raises(ImportRefused) as e:
            ch.prepare(bytearray(bad))
        assert e.value.step == "login" and not e.value.did_not_run
        assert bad.decode("latin-1") not in str(e.value) or bad == b""
    finally:
        ch.close()


def test_prepare_after_close_is_refused():
    ch = FifoChannel()
    ch.close()
    with pytest.raises(RuntimeError):
        ch.prepare(bytearray(b"pw"))


@pytest.mark.parametrize("kind", ["regular", "symlink"])
def test_prepare_refuses_a_fifo_path_that_is_not_a_fifo(tmp_path, kind):
    """The parent writes only into its own FIFO: a swapped path is refused, nothing written."""
    ch = FifoChannel()
    target = tmp_path / "target"
    target.write_bytes(b"")
    try:
        ch.fifo.unlink()
        if kind == "regular":
            ch.fifo.write_bytes(b"")
        else:
            ch.fifo.symlink_to(target)
        with pytest.raises(ImportRefused) as e:
            ch.prepare(bytearray(b"pw-swapped"))
        assert e.value.step == "login" and e.value.did_not_run
        assert ch._fd is None
        written = ch.fifo.read_bytes() if kind == "regular" else b""
        assert written == b"" and target.read_bytes() == b""
    finally:
        ch.close()


def test_prepare_write_error_is_a_refusal(monkeypatch):
    from autohotfix.importer import channel

    def fail(fd, data):
        raise BlockingIOError("full")

    ch = FifoChannel()
    try:
        monkeypatch.setattr(channel.os, "write", fail)
        with pytest.raises(ImportRefused) as e:
            ch.prepare(bytearray(b"pw"))
        monkeypatch.undo()
        assert (e.value.step, e.value.why, e.value.did_not_run) == (
            "login",
            "cannot hand the password to askpass",
            True,
        )
        assert ch._fd is None
    finally:
        ch.close()
