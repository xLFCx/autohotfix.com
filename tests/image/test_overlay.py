# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Alpine image overlay and in-chroot setup, proved statically (decision 0078 r5 r7 r8).

Nothing here builds or boots anything: it reads the files Task 13's build.sh copies in.
"""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from autohotfix import cli
from autohotfix.appliance import layout

IMAGE = Path(__file__).resolve().parents[2] / "image"
ROOTFS = IMAGE / "rootfs"
REPO = IMAGE.parent


def text(rel: str) -> str:
    return (ROOTFS / rel).read_text()


def lines(rel: str) -> list[str]:
    return [ln for ln in text(rel).splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def scripts() -> list[Path]:
    out = [IMAGE / "setup.sh"]
    out += [p for p in ROOTFS.rglob("*") if p.is_file() and p.read_text().startswith("#!")]
    return out


def shell_var(rel: str, name: str) -> str:
    """The value of `name="..."` in an openrc script."""
    m = re.search(rf'^{name}="?([^"\n]*)"?$', text(rel), re.MULTILINE)
    assert m, f"{name} not set in {rel}"
    return m.group(1)


def test_inittab_no_getty_and_console_on_tty1_ttyS0():
    rows = lines("etc/inittab")
    assert not [r for r in rows if "getty" in r or "login" in r or "/bin/sh" in r or "ash" in r]
    for tty in ("tty1", "ttyS0"):
        assert f"{tty}::respawn:/usr/bin/autohotfix appliance console --tty /dev/{tty}" in rows
    assert "::sysinit:/sbin/openrc sysinit" in rows
    assert "::sysinit:/sbin/openrc boot" in rows
    assert "::wait:/sbin/openrc default" in rows
    assert "::shutdown:/sbin/openrc shutdown" in rows
    assert not [r for r in rows if r.startswith("::ctrlaltdel:") and r != "::ctrlaltdel:/bin/true"]


def test_packages_names():
    names = [
        ln.split("=")[0].strip()
        for ln in (IMAGE / "packages.txt").read_text().splitlines()
        if ln.strip() and not ln.startswith("#")
    ]
    plan = [
        *("python3", "nginx", "openssl", "openssh-client-default", "sqlite", "e2fsprogs"),
        *("util-linux-misc", "lsblk", "blkid", "chrony", "qemu-guest-agent"),
        *("open-vm-tools", "ifupdown-ng"),
    ]
    base = {"alpine-base", "linux-virt"}
    # R31: busybox `ip` has no -j; tls.default_ips / global_v6 and discover read `ip -j`
    # tzdata: config/_validate.py checks every host's windows.tz with ZoneInfo; the image has no
    # tzdata wheel, so without the apk no zone loads, not even "UTC" (launch review B2)
    assert set(names) == set(plan) | {"su-exec", "iproute2-minimal", "tzdata"} | base
    assert len(names) == len(set(names))
    for bad in ("openssh-server", "openssh", "dropbear", "agetty", "util-linux-login"):
        assert bad not in names


def test_alpine_env_has_the_three_keys():
    kv = dict(
        ln.split("=", 1)
        for ln in (IMAGE / "alpine.env").read_text().splitlines()
        if ln.strip() and not ln.startswith("#")
    )
    assert set(kv) == {
        "ALPINE_BRANCH",
        "ALPINE_MAKE_VM_IMAGE_COMMIT",
        "ALPINE_MAKE_VM_IMAGE_SHA256",
    }
    assert re.fullmatch(r"v3\.\d+", kv["ALPINE_BRANCH"])
    # pinned by Task 14's first real build (alpine-make-vm-image v0.13.4)
    assert re.fullmatch(r"[0-9a-f]{40}", kv["ALPINE_MAKE_VM_IMAGE_COMMIT"])
    assert re.fullmatch(r"[0-9a-f]{64}", kv["ALPINE_MAKE_VM_IMAGE_SHA256"])


def board_args() -> list[str]:
    rel = "etc/init.d/autohotfix-board"
    return shlex.split(shell_var(rel, "command_args"))


def test_board_service_stop_timeout_150_and_user():
    rel = "etc/init.d/autohotfix-board"
    assert text(rel).startswith("#!/sbin/openrc-run")
    assert shell_var(rel, "retry") == "TERM/150/KILL/5"
    assert shell_var(rel, "command_user") == "autohotfix:autohotfix"
    assert shell_var(rel, "command") == "/usr/bin/autohotfix"
    assert shell_var(rel, "supervisor") == "supervise-daemon"
    body = text(rel)
    assert re.search(r"need\b.*autohotfix-firstboot", body)
    start_pre = body[body.index("start_pre()") :]
    assert str(layout.MARKER) in start_pre and "return 1" in start_pre
    assert "grep -q '^autohotfix-data v2 '" in start_pre  # a 0.1.0 disk never starts the board


def test_board_service_paths_come_from_layout():
    args = board_args()
    want = {
        "--config-dir": layout.CONFIG,
        "--state": layout.STATE,
        "--secrets-dir": layout.SECRETS,
        "--tls-dir": layout.TLS_DIR,  # root's: the board reads the certificate (0078 r4)
        "--front-socket": layout.FRONT_SOCKET,
        "--keys-dir": layout.KEYS,
        "--known-hosts": layout.KNOWN_HOSTS,
        "--appliance-status": layout.PATCH_STATUS,  # root's: the board cannot fake it
    }
    assert args[:2] == ["board", "serve"]
    for flag, path in want.items():
        assert args[args.index(flag) + 1] == str(path), flag


def test_board_service_no_import_without_tls():
    assert "--import-without-tls" not in text("etc/init.d/autohotfix-board")
    assert "--import-without-tls" not in board_args()
    assert "--listen" not in board_args()  # loopback default; the front is the socket


def test_firstboot_service():
    rel = "etc/init.d/autohotfix-firstboot"
    body = text(rel)
    assert body.startswith("#!/sbin/openrc-run")
    assert re.search(r"need\b.*localmount.*net|need\b.*net.*localmount", body)
    before = re.search(r"^\s*before\b(.*)$", body, re.MULTILINE).group(1).split()
    # nginx's config names files on the data disk: it must not start before firstboot mounts it
    assert before == ["nginx", "autohotfix-board"]  # R21b
    assert "/usr/bin/autohotfix appliance firstboot" in body


def test_guest_agents_start_only_on_their_hypervisor():
    body = text("etc/init.d/autohotfix-guest-agents")
    assert "/sys/class/dmi/id/sys_vendor" in body
    assert "QEMU" in body and "VMware" in body
    assert "qemu-guest-agent" in body and "open-vm-tools" in body
    setup = (IMAGE / "setup.sh").read_text()
    assert "rc-update add autohotfix-guest-agents" in setup
    # Alpine's own agent scripts stay untouched and are not enabled on their own
    assert not re.search(r"rc-update add (qemu-guest-agent|open-vm-tools)", setup)


def cron_rows(rel: str) -> list[list[str]]:
    return [ln.split(None, 5) for ln in lines(rel)]


def test_crontabs_exact_cadence():
    rows = cron_rows("etc/crontabs/autohotfix")
    assert [(r[0], r[5]) for r in rows] == [
        ("*/5", "/usr/bin/autohotfix appliance job sample"),
        ("*/15", "/usr/bin/autohotfix appliance job notify"),
        ("7,22,37,52", "/usr/bin/autohotfix appliance job run"),
    ]
    assert all(r[1:5] == ["*", "*", "*", "*"] for r in rows)
    root = cron_rows("etc/crontabs/root")
    assert root == [["40", "3", "*", "*", "*", "/usr/bin/autohotfix appliance patch"]]
    assert "periodic" not in text("etc/crontabs/root")


def test_every_command_line_is_accepted_by_the_real_parser():
    cmds: list[str] = []
    for r in cron_rows("etc/crontabs/autohotfix") + cron_rows("etc/crontabs/root"):
        cmds.append(r[5])
    cmds += [r.split(":respawn:", 1)[1] for r in lines("etc/inittab") if ":respawn:" in r]
    hook = text("etc/udhcpc/post-bound/autohotfix")
    cmds += re.findall(r"/usr/bin/autohotfix appliance readdress(?= 2>)", hook)
    cmds += re.findall(
        r"^\s*/usr/bin/autohotfix appliance firstboot$",
        text("etc/init.d/autohotfix-firstboot"),
        re.MULTILINE,
    )
    cmds.append("/usr/bin/autohotfix " + " ".join(shlex.quote(a) for a in board_args()))
    cmds = [c.strip() for c in cmds]
    assert len(cmds) == 9, cmds  # 3 jobs, patch, 2 consoles, readdress, firstboot, board
    p = cli._parser()
    for c in cmds:
        argv = shlex.split(c)
        assert argv[0] == "/usr/bin/autohotfix"
        p.parse_args(argv[1:])  # raises SystemExit on an unknown flag or command


def test_udhcpc_hook_runs_readdress_in_background_to_syslog():
    rel = "etc/udhcpc/post-bound/autohotfix"
    body = text(rel)
    assert body.startswith("#!/bin/sh")
    assert "/usr/bin/autohotfix appliance readdress" in body
    assert "logger -t autohotfix-readdress" in body
    assert re.search(r"&\s*$", body.rsplit("exit 0", 1)[0].strip(), re.MULTILINE)
    assert "exit 0" in body
    assert (ROOTFS / rel).stat().st_mode & 0o111


def test_small_files():
    assert text("etc/hostname").strip() == "autohotfix"
    assert text("etc/motd") == ""
    ifc = lines("etc/network/interfaces")
    assert "auto eth0" in ifc and "iface eth0 inet dhcp" in ifc
    assert "iface lo inet loopback" in ifc
    fs = lines("etc/fstab.autohotfix")
    assert len(fs) == 1
    dev, mp, fstype, opts, dump, pas = fs[0].split()
    assert (dev, mp, fstype) == ("LABEL=ahf-data", str(layout.DATA), "ext4")
    assert {"nofail", "noauto", "nodev", "nosuid", "noexec"} <= set(opts.split(","))
    assert (dump, pas) == ("0", "0")


def test_setup_creates_user_901_and_fails_if_taken():
    s = (IMAGE / "setup.sh").read_text()
    assert "addgroup -S -g 901 autohotfix" in s
    assert "adduser -S -D -H -u 901 -s /sbin/nologin -G autohotfix autohotfix" in s
    taken = s.index("901")
    assert "exit 1" in s[: s.index("addgroup")] or "exit 1" in s[taken : taken + 400]
    assert not re.search(r"adduser .*-G (nginx|wheel|adm|root)", s)


def test_setup_never_enables_sshd_and_locks_root():
    s = (IMAGE / "setup.sh").read_text()
    assert not re.search(r"rc-update add\s+(sshd|dropbear|getty|openssh)", s)
    assert re.search(r"rc-update del\s+sshd", s)
    assert "passwd -l root" in s
    for svc in ("autohotfix-firstboot", "nginx", "autohotfix-board", "crond", "chronyd"):
        assert re.search(rf"rc-update add {svc} default", s), svc
    assert "/opt/autohotfix" in s and "LICENSE" in s
    assert "tests" not in re.sub(r"#.*", "", s)  # only autohotfix/ and LICENSE are copied
    assert "http.d/default.conf" in s
    # python3 -I ignores PYTHONPATH (and `-m` needs it), so the wrapper sets sys.path itself
    wrapper = s.split("<<'WRAP'\n")[1].split("WRAP\n")[0]
    assert wrapper.startswith("#!/bin/sh\nexec /usr/bin/python3 -I -c ")
    assert (
        'sys.path.insert(0, "/opt/autohotfix")' in wrapper and 'run_module("autohotfix"' in wrapper
    )
    assert "PYTHONPATH" not in wrapper


def test_extlinux_hidden_menu_with_master_password_and_serial_console():
    s = (IMAGE / "setup.sh").read_text()
    assert "timeout=1" in s and "timeout=0" not in s  # 0 would wait forever at the menu
    assert "hidden=1" in s
    m = re.search(r"^HASH='(\$6\$[^']+)'$", s, re.MULTILINE)
    assert m, "a crypt hash password= line"
    assert re.fullmatch(r"\$6\$[./A-Za-z0-9]{8,16}\$[./A-Za-z0-9]{86}", m.group(1))
    assert 'default_kernel_opts="console=tty1 console=ttyS0,115200 quiet"' in s
    assert "update-extlinux" in s


def test_overlay_passes_leak_gate():
    r = subprocess.run(
        [sys.executable, "-m", "tools.leak_gate", str(IMAGE)],
        check=False, cwd=REPO, capture_output=True, text=True,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("path", scripts(), ids=lambda p: str(p.relative_to(IMAGE)))
def test_shell_scripts_parse(path):
    # openrc-run scripts are POSIX sh with a different shebang; sh -n only needs the syntax
    r = subprocess.run(["sh", "-n", str(path)], check=False, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


EXPECTED_MODES = {
    "etc/init.d/autohotfix-firstboot": "755",
    "etc/init.d/autohotfix-board": "755",
    "etc/init.d/autohotfix-guest-agents": "755",
    "etc/udhcpc/post-bound/autohotfix": "755",
    "etc/udhcpc/post-renew/autohotfix": "755",
    "etc/crontabs/autohotfix": "600",
    "etc/crontabs/root": "600",
    "etc/inittab": "644",
    "etc/network/interfaces": "644",
    "etc/hostname": "644",
    "etc/motd": "644",
    "etc/sysctl.d/autohotfix.conf": "644",
}


def test_overlay_is_installed_file_by_file_with_a_mode_table():
    s = (IMAGE / "setup.sh").read_text()
    assert "cp -a" not in s  # never the build checkout's owner and modes, never onto / or /etc
    on_disk = {str(p.relative_to(ROOTFS)) for p in ROOTFS.rglob("*") if p.is_file()}
    assert on_disk == set(EXPECTED_MODES) | {"etc/fstab.autohotfix"}
    for rel, mode in EXPECTED_MODES.items():
        assert re.search(rf"install -D -o root -g root -m {mode} \S*{re.escape(rel)}\b", s), rel
    assert not re.search(r"chmod\s+\S+\s+/\s|chown\s+\S+\s+/\s|chmod\s+\S+\s+/etc\s", s)


def test_hooks_cover_renew_and_wait_for_the_data_disk():
    for ev in ("bound", "renew"):
        body = text(f"etc/udhcpc/post-{ev}/autohotfix")
        assert "/var/lib/autohotfix/.autohotfix-data" in body
        guard = body.index(".autohotfix-data")
        assert guard < body.index("appliance readdress")
        assert "mountpoint -q /var/lib/autohotfix" in body
    assert text("etc/udhcpc/post-bound/autohotfix").split("\n", 1)[1] == text(
        "etc/udhcpc/post-renew/autohotfix"
    ).split("\n", 1)[1].replace("renew", "bound")


def test_wrapper_uses_absolute_python_and_setup_is_robust():
    s = (IMAGE / "setup.sh").read_text()
    assert "exec /usr/bin/python3 -I -c " in s  # crond sets no PATH
    # R24: checked-hash .pyc files carry no mtime, so two builds compare equal in the manifest
    assert "python3 -m compileall -q --invalidation-mode checked-hash /opt/autohotfix" in s
    assert re.search(r"passwd -l root.*\|\| true", s)
    assert "relative" in "\n".join(s.split("\ncd /etc")[0].splitlines()[-3:]).lower()


@pytest.mark.parametrize(
    "vendor, channel, want",
    [
        ("QEMU", True, "qemu-guest-agent"),
        ("QEMU", False, ""),  # no virtio-serial channel: qemu-ga would fail, a red service
        ("VMware, Inc.", False, "open-vm-tools"),
        ("Other", True, ""),
    ],
)
def test_guest_agent_choice(tmp_path, vendor, channel, want):
    """The agent is picked by the DMI vendor; qemu-ga only when its channel exists (T15 boot:
    plain QEMU without the channel showed `ERROR: qemu-guest-agent failed to start`)."""
    body = text("etc/init.d/autohotfix-guest-agents")
    fn = re.search(r"(?ms)^_agent\(\) \{.*?^\}$", body).group(0)
    dmi, port = tmp_path / "sys_vendor", tmp_path / "org.qemu.guest_agent.0"
    dmi.write_text(vendor + "\n")
    if channel:
        port.write_text("")
    assert "/sys/class/dmi/id/sys_vendor" in fn and "/dev/virtio-ports/org.qemu.guest_agent.0" in fn
    fn = fn.replace("/sys/class/dmi/id/sys_vendor", str(dmi))
    fn = fn.replace("/dev/virtio-ports/org.qemu.guest_agent.0", str(port))
    r = subprocess.run(["sh", "-c", fn + "\n_agent"], capture_output=True, text=True, check=False,
                       timeout=30)  # fmt: skip
    assert r.stdout.strip() == want and r.stderr == ""


def test_guest_agents_never_fail_boot():
    body = text("etc/init.d/autohotfix-guest-agents")
    assert "ewarn" in body
    assert "eend $?" not in body


def test_every_script_is_executable_and_has_spdx():
    for p in scripts():
        assert p.stat().st_mode & 0o100, p
        assert "SPDX-License-Identifier: AGPL-3.0-only" in p.read_text()


def test_crontabs_are_root_owned_for_busybox_crond():
    s = (IMAGE / "setup.sh").read_text()
    # busybox crond reads a crontab only when ROOT owns it (DAEMON_UID 0), whatever user it names
    for name in ("autohotfix", "root"):
        assert "-o root -g root -m 600" in s
        assert re.search(rf"install -D -o root -g root -m 600 \S*etc/crontabs/{name}\b", s)
    assert "chown autohotfix" not in s


def test_no_secret_or_default_credential_in_overlay():
    for p in IMAGE.rglob("*"):
        if p.is_file() and "out" not in p.relative_to(IMAGE).parts[:1]:  # build outputs: binary
            t = p.read_text()
            assert "authorized_keys" not in t and "known_hosts" not in t.replace(
                "--known-hosts", ""
            ).replace(str(layout.KNOWN_HOSTS), "")


def test_machine_id_is_generated_at_boot_never_baked():
    """launch review r3: without /etc/machine-id the reboot self-guard (decision 0049) is
    did_not_run forever. openrc's machine-id service writes a random id when the file is missing
    or empty; it `need`s root (the rw remount), which belongs to the boot runlevel, so it is
    enabled there. The image itself must carry no id: every clone would share it."""
    s = (IMAGE / "setup.sh").read_text()
    assert re.search(r"(?m)^rc-update add machine-id boot$", s)
    assert not re.search(r"rc-update add machine-id (sysinit|default)", s)
    # nothing the build ran may leave an id behind, and build.sh refuses an image that has one
    assert re.search(r"(?m)^rm -f machine-id$", s)
    b = (IMAGE / "build.sh").read_text()
    assert re.search(r'\[ -e "\$MNT/etc/machine-id" \] && die ', b)
    assert b.index('"$MNT/etc/machine-id"') < b.index("deny_check\n\n")


def test_sysctl_protects_hardlinks_and_symlinks_at_boot():
    """p27 G5 D: root helpers work in directories the board user can write, so the kernel's
    link protections are on (Alpine leaves both 0): the file ships, and the OpenRC `sysctl`
    service that applies the sysctl.d files at boot is in the boot runlevel."""
    conf = {
        k.strip(): v.strip()
        for k, v in (ln.split("=", 1) for ln in lines("etc/sysctl.d/autohotfix.conf"))
    }
    assert conf == {"fs.protected_hardlinks": "1", "fs.protected_symlinks": "1"}
    s = (IMAGE / "setup.sh").read_text()
    assert re.search(r"rc-update show boot \| grep -qw sysctl \|\| rc-update add sysctl boot", s)
