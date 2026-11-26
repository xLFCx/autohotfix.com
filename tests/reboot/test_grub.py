# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The GRUB fallback entry (autohotfix/reboot/grub.py, decisions 0028, 0049): trimmed
grub.cfg fixtures with made-up UUIDs; the function parses text only."""

from __future__ import annotations

from autohotfix.reboot.grub import fallback_entry

HEADER = """\
set default="${saved_entry}"
if [ "${next_entry}" ] ; then
   set default="${next_entry}"
   set next_entry=
   save_env next_entry
fi
"""

DEBIAN13 = (
    HEADER
    + """\
menuentry 'Debian GNU/Linux' --class debian $menuentry_id_option 'gnulinux-simple-0a1b2c3d-0000-4000-8000-000000000001' {
	linux	/boot/vmlinuz-6.12.57+deb13-amd64 root=UUID=0a1b2c3d-0000-4000-8000-000000000001 ro quiet
	initrd	/boot/initrd.img-6.12.57+deb13-amd64
}
submenu 'Advanced options for Debian GNU/Linux' $menuentry_id_option 'gnulinux-advanced-0a1b2c3d-0000-4000-8000-000000000001' {
	menuentry 'Debian GNU/Linux, with Linux 6.12.57+deb13-amd64' --class debian $menuentry_id_option 'gnulinux-6.12.57+deb13-amd64-advanced-0a1b2c3d-0000-4000-8000-000000000001' {
		linux	/boot/vmlinuz-6.12.57+deb13-amd64 root=UUID=0a1b2c3d-0000-4000-8000-000000000001 ro quiet
	}
	menuentry 'Debian GNU/Linux, with Linux 6.12.57+deb13-amd64 (recovery mode)' --class debian $menuentry_id_option 'gnulinux-6.12.57+deb13-amd64-recovery-0a1b2c3d-0000-4000-8000-000000000001' {
		linux	/boot/vmlinuz-6.12.57+deb13-amd64 root=UUID=0a1b2c3d-0000-4000-8000-000000000001 ro single
	}
	menuentry 'Debian GNU/Linux, with Linux 6.12.48+deb13-amd64' --class debian $menuentry_id_option 'gnulinux-6.12.48+deb13-amd64-advanced-0a1b2c3d-0000-4000-8000-000000000001' {
		linux	/boot/vmlinuz-6.12.48+deb13-amd64 root=UUID=0a1b2c3d-0000-4000-8000-000000000001 ro quiet
	}
	menuentry 'Debian GNU/Linux, with Linux 6.12.48+deb13-amd64 (recovery mode)' --class debian $menuentry_id_option 'gnulinux-6.12.48+deb13-amd64-recovery-0a1b2c3d-0000-4000-8000-000000000001' {
		linux	/boot/vmlinuz-6.12.48+deb13-amd64 root=UUID=0a1b2c3d-0000-4000-8000-000000000001 ro single
	}
}
"""
)

UBUNTU = (
    HEADER
    + """\
menuentry 'Ubuntu' --class ubuntu $menuentry_id_option 'gnulinux-simple-0a1b2c3d-0000-4000-8000-000000000002' {
	linux	/boot/vmlinuz-6.8.0-60-generic root=UUID=0a1b2c3d-0000-4000-8000-000000000002 ro
}
submenu 'Advanced options for Ubuntu' $menuentry_id_option 'gnulinux-advanced-0a1b2c3d-0000-4000-8000-000000000002' {
	menuentry 'Ubuntu, with Linux 6.8.0-60-generic' --class ubuntu $menuentry_id_option 'gnulinux-6.8.0-60-generic-advanced-0a1b2c3d-0000-4000-8000-000000000002' {
		linux	/boot/vmlinuz-6.8.0-60-generic root=UUID=0a1b2c3d-0000-4000-8000-000000000002 ro
	}
	menuentry 'Ubuntu, with Linux 6.8.0-59-generic' --class ubuntu $menuentry_id_option 'gnulinux-6.8.0-59-generic-advanced-0a1b2c3d-0000-4000-8000-000000000002' {
		linux	/boot/vmlinuz-6.8.0-59-generic root=UUID=0a1b2c3d-0000-4000-8000-000000000002 ro
	}
}
"""
)

U = "0a1b2c3d-0000-4000-8000-000000000001"


def test_debian13_grub_cfg_entry_path():
    """decision 0028/0049: the previous kernel lives in the Advanced submenu: `sub>entry`."""
    want = f"gnulinux-advanced-{U}>gnulinux-6.12.48+deb13-amd64-advanced-{U}"
    assert fallback_entry(DEBIAN13, "6.12.48+deb13-amd64") == want


def test_ubuntu_grub_cfg_entry_path():
    """decision 0028/0049: same shape on Ubuntu; the recovery entry is never picked."""
    u = "0a1b2c3d-0000-4000-8000-000000000002"
    want = f"gnulinux-advanced-{u}>gnulinux-6.8.0-59-generic-advanced-{u}"
    assert fallback_entry(UBUNTU, "6.8.0-59-generic") == want


def test_simple_entry_is_never_a_fallback():
    """decision 0028/0049: `gnulinux-simple-*` has no version and boots the NEWEST kernel."""
    cfg = HEADER + (
        "menuentry 'X' $menuentry_id_option 'gnulinux-simple-0a1b2c3d-0000-4000-8000-000000000003' {\n"
        "\tlinux\t/boot/vmlinuz-6.1.0-1-amd64 root=/dev/sda1 ro\n}\n"
    )
    assert fallback_entry(cfg, "6.1.0-1-amd64") is None


def test_top_level_version_specific_entry_has_no_submenu_prefix():
    """decision 0049: an entry outside any submenu with its version in its id is its own id."""
    eid = "gnulinux-6.1.0-1-amd64-advanced-0a1b2c3d-0000-4000-8000-000000000003"
    cfg = HEADER + (
        f"menuentry 'X' $menuentry_id_option '{eid}' {{\n"
        "\tlinux\t/boot/vmlinuz-6.1.0-1-amd64 root=/dev/sda1 ro\n}\n"
    )
    assert fallback_entry(cfg, "6.1.0-1-amd64") == eid


def test_newest_kernel_fixtures_never_return_the_simple_entry():
    """decision 0028/0049: for the newest kernel too, only the advanced entry is returned."""
    d = fallback_entry(DEBIAN13, "6.12.57+deb13-amd64")
    u = fallback_entry(UBUNTU, "6.8.0-60-generic")
    assert d == f"gnulinux-advanced-{U}>gnulinux-6.12.57+deb13-amd64-advanced-{U}"
    assert u is not None and "simple" not in u and "advanced" in u


def test_no_next_entry_returns_none():
    """decision 0028/0049: a cfg without `next_entry` handling cannot take `grub-reboot`."""
    cfg = DEBIAN13.replace("next_entry", "something_else")
    assert fallback_entry(cfg, "6.12.48+deb13-amd64") is None


def test_kernel_not_in_cfg_returns_none():
    """decision 0028/0049: no normal entry boots that kernel: no fallback."""
    assert fallback_entry(DEBIAN13, "6.1.0-1-amd64") is None


def test_kernel_with_only_a_recovery_entry_returns_none():
    """decision 0049: recovery mode is not a fallback."""
    cfg = DEBIAN13.replace(
        "gnulinux-6.12.48+deb13-amd64-advanced-", "gnulinux-6.12.48+deb13-amd64-recovery-"
    )
    assert fallback_entry(cfg, "6.12.48+deb13-amd64") is None
