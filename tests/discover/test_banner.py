# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Banner parsing and the OS hint (decision 0052 rule 4)."""

from autohotfix.discover.banner import parse


def test_banner_debian12():
    b = parse(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")
    assert (b.ok, b.software, b.os_guess) == (True, "OpenSSH_9.2p1", "debian-12")
    assert b.comment == "Debian-2+deb12u3"


def test_banner_debian13():
    assert parse(b"SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u1\r\n").os_guess == "debian-13"


def test_banner_ubuntu2204():
    assert parse(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n").os_guess == "ubuntu-22.04"


def test_banner_ubuntu2404():
    assert parse(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n").os_guess == "ubuntu-24.04"


def test_banner_other_is_unknown():
    assert parse(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\n").ok
    assert parse(b"SSH-2.0-OpenSSH_9.0\r\n").os_guess == "unknown"
    assert parse(b"SSH-2.0-OpenSSH_9.7p1 Ubuntu-7ubuntu1\r\n").os_guess == "unknown"
    assert parse(b"SSH-2.0-dropbear_2022.83\r\n").os_guess == "unknown"


def test_banner_garbage_is_not_ssh():
    for line in (b"HTTP/1.1 400 Bad Request\r\n", b"SSH-1.99-x\r\n", b"SSH-2.0-\r\n", b"\xff\xfe"):
        b = parse(line)
        assert not b.ok and b.why and b.os_guess == "unknown"


def test_banner_over_255_bytes_refused():
    assert not parse(b"SSH-2.0-" + b"A" * 248 + b"\r\n").ok  # 258
    assert parse(b"SSH-2.0-" + b"A" * 245 + b"\r\n").ok  # 255


def test_banner_os_guards_need_the_distro_comment():
    assert parse(b"SSH-2.0-OpenSSH_9.6p1\r\n").os_guess == "unknown"
    assert parse(b"SSH-2.0-OpenSSH_9.6p1 Debian-1\r\n").os_guess == "unknown"
