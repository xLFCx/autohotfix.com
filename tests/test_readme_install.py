# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The install guide (docs/install.md, once the README's "Install the appliance" section), the
README's "What the appliance never does" and the release checklist (decision 0078)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
README = (REPO / "README.md").read_text()
INSTALL = (REPO / "docs" / "install.md").read_text()
OVERVIEW = (REPO / "docs" / "overview.md").read_text()
ALL_DOCS = "\n".join(
    [README]
    + [p.read_text() for p in sorted((REPO / "docs").rglob("*.md")) if "decisions" not in p.parts]
)
CHECKLIST = REPO / "docs" / "release-checklist.md"

VERIFY = (
    "ssh-keygen -Y verify -f allowed_signers -I release@autohotfix.com "
    "-n autohotfix-release -s SHA256SUMS.sig < SHA256SUMS"
)

# The order the brief fixes.
HEADINGS = [
    "# Install the appliance",
    "## Download the files",
    "## Verify the download",
    "## Proxmox",
    "## VMware and VirtualBox",
    "## First boot and the console",
    "## The certificate warning",
    "## Claiming the appliance",
    "## A static address",
    "## Forgot the password",
    "## Upgrading",
    "## The bootloader limit",
    "## Reboot needed and the nightly patch",
]


def _install() -> str:
    return INSTALL


def _never(text: str) -> str:
    start = text.index("## What the appliance never does")
    return text[start : text.index("\n## ", start + 1)]


def test_headings_present_in_order_and_linked_from_the_readme() -> None:
    pos = [INSTALL.index(f"\n{h}\n") if i else INSTALL.index(h) for i, h in enumerate(HEADINGS)]
    assert pos == sorted(pos)
    assert "](docs/install.md)" in README
    assert "## What the appliance never does" in README


def test_never_does_is_the_same_in_the_readme_and_the_overview() -> None:
    """The README and docs/overview.md carry the same list; only the Vulnerabilities link
    target differs (each relative to its own file)."""
    readme = _never(README).replace("(docs/reference/vulnerabilities.md)", "(#vulnerabilities)")
    assert readme == _never(OVERVIEW)


def test_verify_commands_match_release_py() -> None:
    text = _install()
    assert VERIFY in text
    assert "sha256sum -c SHA256SUMS" in text
    assert text.index(VERIFY) < text.index("sha256sum -c SHA256SUMS")
    src = (REPO / "tools" / "release.py").read_text()
    for part in ('"-Y", "verify"', '"-I", PRINCIPAL', '"-n", NAMESPACE'):
        assert part in src


def test_release_file_names_listed() -> None:
    text = _install()
    for n in (
        "autohotfix-V-system.qcow2",
        "autohotfix-V-data.qcow2",
        "autohotfix-V.ova",
        "manifest.json",
        "SHA256SUMS",
        "SHA256SUMS.sig",
    ):
        assert n in text, n
    assert "patchtest" not in text


def test_proxmox_and_limits_stated() -> None:
    text = _install()
    assert "qm importdisk" in text
    assert text.index("-system.qcow2 <storage>") < text.index("-data.qcow2 <storage>")
    for s in ("BIOS", "virtio", "scsi0", "scsi1", "[N]", "[R]", "ahf-data", "03:40"):
        assert s in text, s
    assert "no phone-home" in _never(README)
    assert "boot something else" in text


def test_allowed_signers_line_matches_the_real_key() -> None:
    m = re.search(
        r"^(release@autohotfix\.com namespaces=\"autohotfix-release\" ssh-ed25519 \S+)$",
        INSTALL,
        re.MULTILINE,
    )
    assert m, "allowed_signers line missing from the install guide"
    pub = Path("/root") / ("autohotfix" + "-private") / "release-signing" / "autohotfix-release.pub"
    if not pub.is_file():
        pytest.skip("the signing public key is not on this machine")
    keytype, blob = pub.read_text().split()[:2]
    assert m.group(1).endswith(f"{keytype} {blob}")


def test_checklist_covers_the_ova_test_and_release_steps() -> None:
    text = CHECKLIST.read_text()
    for s in (
        "other5xLinux64Guest",
        "vmx-13",
        "SATA",
        "adopted",
        "same password",
        "release.py verify",
        "v<ver>",
        "autohotfix.com",
    ):
        assert s in text, s


def test_old_cron_text_is_gone() -> None:
    assert "Until the image ships its timer" not in ALL_DOCS


def test_static_address_reissues_certificate_and_patch_time_is_utc() -> None:
    text = _install()
    assert "only once the appliance has restarted" not in text
    assert "new certificate issued" in text
    assert "NEW certificate fingerprint" in text
    assert "Network saved; setup finishes after a restart ([P], then start the VM)." in text
    assert "03:40 local time" not in text
    assert "UTC" in text
    assert "local time" not in CHECKLIST.read_text()


def test_claim_page_asks_for_code_and_password_then_lands_on_setup() -> None:
    """Final review I2: the claim page (board/html.py claim_page) takes the code AND the new
    password twice; Setup comes after, it does not ask for the password."""
    text = _install()
    claim = text[text.index("## Claiming the appliance") : text.index("## A static address")]
    assert "claim code and for the new admin\npassword, typed twice" in claim
    assert "lands on\nSetup" in claim
    assert "choose the admin password and begin" not in claim
    src = (REPO / "autohotfix" / "board" / "html.py").read_text()
    for field in ('name="code"', 'name="password"', 'name="password2"'):
        assert field in src
    check = CHECKLIST.read_text()
    assert "set a password." not in check
    assert "the new admin password twice. After the claim the browser lands on Setup." in check


def test_sample_screen_network_line_matches_the_console() -> None:
    """Final review M3: the console renders `Network: DHCP (eth0)  <address>` (no prefix)."""
    from autohotfix.appliance import console

    text = _install()
    s = console.Status(
        version="0.1.0", url="https://192.0.2.50/", fingerprint=None, claim=None,
        net_mode="dhcp", iface="eth0", addresses=("192.0.2.50",), stop=None, notices=(),
        jobs="Jobs: not run yet", os_updates="OS updates: not run yet",
    )  # fmt: skip
    line = console._net_line(s)
    assert line == "Network: DHCP (eth0)  192.0.2.50"
    assert f"\n{line}\n" in text
    assert "dhcp (eth0)" not in text


def test_outbound_list_names_the_preconfigured_mirror_and_ntp_pool() -> None:
    """Final review M2: besides what the user configures, the Alpine mirror (nightly patch) and
    chrony's default NTP pool are contacted."""
    never = _never(README)
    assert "only outbound" not in never.replace("\n", " ")
    for s in ("dl-cdn.alpinelinux.org", "/etc/apk/repositories", "pool.ntp.org", "chrony"):
        assert s in never, s
    setup = (REPO / "image" / "setup.sh").read_text()
    assert "repositories" not in setup  # the image keeps alpine-make-vm-image's default mirror
    assert "chrony.conf" not in setup  # and chrony's default pool
    build = (REPO / "image" / "build.sh").read_text()
    assert "--mirror-uri" not in build and "--repositories-file" not in build


def test_upgrade_warns_of_a_new_address_and_fingerprint() -> None:
    """Final review M4: a new VM usually has a new MAC, so a new lease, address and certificate."""
    text = _install()
    up = text[text.index("## Upgrading") : text.index("## The bootloader limit")]
    flat = " ".join(up.split())
    assert "new MAC address" in flat
    assert "new certificate with a new fingerprint" in flat
    assert "compare the fingerprint in the browser again" in flat
    assert "MAC address" in flat and "static address" in flat


def test_keep_the_address_before_importing_and_the_recovery() -> None:
    """Launch review B3 / r6: an address change after an import cuts every host off (from= pin),
    so the static-address and upgrade sections say to keep the address, and the README names
    the warning and the recovery."""
    text = _install()
    static = " ".join(text[text.index("## A static address") : text.index("## Forgot")].split())
    assert "Fix the address before you import hosts." in static and "DHCP reservation" in static
    up = " ".join(text[text.index("## Upgrading") : text.index("## The bootloader")].split())
    assert "Keep the address" in up and "same static address" in up
    assert "! address changed; re-key on board Setup: <host ids>" in up
    assert "autohotfix: address changed, key refused by <host id>" in up
    assert "Host access" in up and "NAT" in up
    # fix round 1, I1: a NAT host is shown, never named; no claim that a re-key clears it
    assert "`through NAT: not checked`" in up and "never named in the banner" in up
    assert "re-key it once to record" not in up
    flat0 = " ".join(ALL_DOCS.split())
    assert "for every imported host, the exact line to paste" in flat0
    assert "then the line is installed, like an import" in flat0
    flat = " ".join(ALL_DOCS.split())
    assert "**Forget host key for `<address>`** (`POST /act/forget_host_key`)" in flat
    assert "**Re-key** (`POST /act/rekey`)" in flat


def test_install_section_says_first_what_the_board_cannot_do() -> None:
    """Launch review B8: the top of the install section lists what an appliance user still
    cannot do from the board, and the board no longer calls its onboarding forms CLI-only."""
    text = _install()
    head = text[: text.index("## Download the files")]
    assert "What the board cannot do yet" in head
    for item in ("VMware or Hyper-V", "rotate a Proxmox API token", "board password",
                 "remove or change a hypervisor connection", "un-approve or remove a host",
                 "clear a unit's precheck"):  # fmt: skip
        assert item in head
    for done in ("pickup, precheck and health", "reboot policy", "Reboot now", "watch",
                 "alert channels", "snapshot revert"):  # fmt: skip
        assert done in head
    assert "`proposals add` (other than sign-off)" not in ALL_DOCS
    board = (REPO / "docs" / "reference" / "board.md").read_text()
    assert "\n## Finishing onboarding from the board\n" in board
