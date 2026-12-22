# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""tools/release.py: manifest, SHA256SUMS, sign, verify and compare (decision 0078 r9 r10).

Nothing here builds an image: a fake image root, a fake apk cache and fake release files stand in
for what image/build.sh produces. Keys are throwaway ed25519 keys made in tmp_path.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from tools import disk_scan, release

REPO = Path(__file__).resolve().parents[2]
BUILD_SH = REPO / "image" / "build.sh"
VER = "1.2.3"
NEEDS_SSH_KEYGEN = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None, reason="ssh-keygen is not installed"
)


def ip(*parts: str) -> str:
    # Built at runtime so no private-IP literal sits in a tracked file.
    return ".".join(parts)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- a fake build: overlay, app, image root, apk cache, release files ---


def make_build(tmp_path: Path, *, ovf_text: str | None = None) -> dict[str, Path]:
    src = tmp_path / "src"
    overlay = src / "image" / "rootfs"
    (overlay / "etc" / "init.d").mkdir(parents=True)
    (overlay / "etc" / "init.d" / "autohotfix-board").write_text("#!/sbin/openrc-run\n")
    (overlay / "etc" / "hostname").write_text("autohotfix\n")
    (overlay / "etc" / "fstab.autohotfix").write_text(
        "# appended\nLABEL=ahf-data /var/lib/autohotfix ext4 noauto,nofail 0 0\n"
    )
    app = src / "autohotfix"
    (app / "sub").mkdir(parents=True)
    (app / "__init__.py").write_text("X = 1\n")
    (app / "sub" / "__init__.py").write_text("")
    (app / "__pycache__").mkdir()
    (app / "__pycache__" / "junk.cpython-312.pyc").write_bytes(b"\0local")
    (src / "LICENSE").write_text("AGPL\n")
    packages = src / "image" / "packages.txt"
    packages.write_text("# comment\nalpine-base=3.24.0-r0\npython3\n")

    root = tmp_path / "mnt"
    (root / "etc" / "init.d").mkdir(parents=True)
    (root / "etc" / "init.d" / "autohotfix-board").write_text("#!/sbin/openrc-run\n")
    (root / "etc" / "init.d" / "sshd-not-ours").write_text("x\n")
    (root / "etc" / "hostname").write_text("autohotfix\n")
    (root / "etc" / "fstab").write_text(
        "UUID=abc / ext4 rw 0 1\nLABEL=ahf-data /var/lib/autohotfix ext4 noauto,nofail 0 0\n"
    )
    opt = root / "opt" / "autohotfix"
    (opt / "autohotfix" / "sub").mkdir(parents=True)
    (opt / "autohotfix" / "__pycache__").mkdir()
    (opt / "autohotfix" / "__init__.py").write_text("X = 1\n")
    (opt / "autohotfix" / "sub" / "__init__.py").write_text("")
    (opt / "autohotfix" / "__pycache__" / "__init__.cpython-312.pyc").write_bytes(b"\0pyc")
    (opt / "LICENSE").write_text("AGPL\n")
    dist = opt / f"autohotfix-{VER}.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_bytes(release.dist_info_metadata(VER))
    (root / "usr" / "bin").mkdir(parents=True)
    (root / "usr" / "bin" / "autohotfix").write_text("#!/bin/sh\nexec python3\n")
    db = root / "lib" / "apk" / "db"
    db.mkdir(parents=True)
    (db / "installed").write_text(
        "C:Q1aaa=\nP:alpine-base\nV:3.24.0-r0\nA:x86_64\n\n"
        "C:Q1bbb=\nP:python3\nV:3.12.9-r1\nA:x86_64\nL:PSF-2.0\nF:usr/bin\nR:python3\nZ:Q1x=\n\n"
        "C:Q1ccc=\nP:musl\nV:1.2.5-r10\nA:x86_64\nL:MIT\nF:lib\nR:libc.musl-x86_64.so.1\n"
        "Z:Q1y=\n\n"
    )

    cache = tmp_path / "apkcache"
    cache.mkdir()
    for n in ("alpine-base-3.24.0-r0", "python3-3.12.9-r1", "musl-1.2.5-r10"):
        (cache / f"{n}.0a1b2c3d.apk").write_bytes(n.encode())
    (cache / "APKINDEX.0a1b2c3d.tar.gz").write_bytes(b"idx")

    out = tmp_path / "out"
    out.mkdir()
    (out / f"autohotfix-{VER}-system.qcow2").write_bytes(b"system")
    (out / f"autohotfix-{VER}-data.qcow2").write_bytes(b"data")
    write_ova(out / f"autohotfix-{VER}.ova", ovf_text or render_test_ovf())
    return {
        "out": out,
        "overlay": overlay,
        "app": app,
        "root": root,
        "cache": cache,
        "packages": packages,
    }


def render_test_ovf() -> str:
    tmpl = (REPO / "image" / "ova" / "autohotfix.ovf.in").read_text()
    return release.render_ovf(tmpl, VER, 2 << 30, 8 << 30, 123456, 4567)


def write_ova(path: Path, ovf_text: str) -> None:
    members = release.ova_members(VER)
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as tar:
        for name in members:
            data = ovf_text.encode() if name.endswith(".ovf") else name.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def manifest_args(b: dict[str, Path], out: Path | None = None) -> list[str]:
    return [
        "manifest",
        str(out or b["out"]),
        "--alpine-branch",
        "v3.24",
        "--packages",
        str(b["packages"]),
        "--overlay",
        str(b["overlay"]),
        "--app",
        str(b["app"]),
        "--image-root",
        str(b["root"]),
        "--apk-cache",
        str(b["cache"]),
    ]


@pytest.fixture
def nodeny(monkeypatch):
    monkeypatch.setenv("AUTOHOTFIX_LEAK_NO_DENYLIST", "1")
    monkeypatch.delenv("AUTOHOTFIX_DENYLIST", raising=False)


@pytest.fixture(autouse=True)
def fake_disks(monkeypatch):
    """The fake release disks are plain bytes, not qcow2/vmdk (test_disk_scan.py has real ones)."""
    monkeypatch.setattr(disk_scan, "to_raw", lambda src, _fmt, dst: shutil.copyfile(src, dst))


# --- manifest ---


def test_manifest_deterministic(tmp_path):
    b = make_build(tmp_path)
    assert release.main(manifest_args(b)) == 0
    first = (b["out"] / "manifest.json").read_bytes()
    assert release.main(manifest_args(b)) == 0
    assert (b["out"] / "manifest.json").read_bytes() == first
    m = json.loads(first)
    assert first.decode() == json.dumps(m, sort_keys=True, indent=2) + "\n"
    assert set(m) == {"version", "alpine_branch", "packages", "added_files", "release_files"}
    assert m["version"] == VER and m["alpine_branch"] == "v3.24"
    assert m["packages"] == sorted(m["packages"], key=lambda p: p["name"])
    assert {p["name"]: p["version"] for p in m["packages"]} == {
        "alpine-base": "3.24.0-r0",
        "python3": "3.12.9-r1",
        "musl": "1.2.5-r10",
    }
    base = next(p for p in m["packages"] if p["name"] == "alpine-base")
    assert base["apk_sha256"] == sha(b"alpine-base-3.24.0-r0")
    assert {p["name"]: p["apk_checksum"] for p in m["packages"]} == {
        "alpine-base": "Q1aaa=",
        "python3": "Q1bbb=",
        "musl": "Q1ccc=",
    }
    paths = [f["path"] for f in m["added_files"]]
    assert paths == sorted(paths)
    assert set(paths) == {
        "/etc/init.d/autohotfix-board",
        "/etc/hostname",
        "/opt/autohotfix/LICENSE",
        "/opt/autohotfix/autohotfix/__init__.py",
        "/opt/autohotfix/autohotfix/sub/__init__.py",
        "/opt/autohotfix/autohotfix/__pycache__/__init__.cpython-312.pyc",  # R24
        f"/opt/autohotfix/autohotfix-{VER}.dist-info/METADATA",  # R32
        "/usr/bin/autohotfix",
    }
    assert [r["name"] for r in m["release_files"]] == sorted(release.release_names(VER))
    for r in m["release_files"]:
        data = (b["out"] / r["name"]).read_bytes()
        assert r["sha256"] == sha(data) and r["size"] == len(data)
    assert "time" not in first.decode().lower()


def test_manifest_refuses_a_pin_mismatch(tmp_path):
    b = make_build(tmp_path)
    b["packages"].write_text("alpine-base=3.24.0-r1\n")
    assert release.main(manifest_args(b)) == 1
    assert not (b["out"] / "manifest.json").exists()


def test_manifest_refuses_overlay_that_differs_from_the_image(tmp_path):
    b = make_build(tmp_path)
    (b["root"] / "etc" / "hostname").write_text("other\n")
    assert release.main(manifest_args(b)) == 1
    assert not (b["out"] / "manifest.json").exists()


def test_manifest_refuses_app_file_not_in_source(tmp_path):
    b = make_build(tmp_path)
    (b["root"] / "opt" / "autohotfix" / "autohotfix" / "planted.py").write_text("x\n")
    assert release.main(manifest_args(b)) == 1


def test_dist_info_metadata_is_exactly_three_lines():
    assert release.dist_info_metadata("0.1.0") == (
        b"Metadata-Version: 2.1\nName: autohotfix\nVersion: 0.1.0\n"
    )
    assert release.dist_info_name("0.1.0") == "autohotfix-0.1.0.dist-info/METADATA"
    with pytest.raises(ValueError):
        release.dist_info_metadata("0.1")


def test_dist_info_metadata_is_what_importlib_reads(tmp_path):
    """R32: the console's version comes from importlib.metadata over the app directory"""
    d = tmp_path / f"autohotfix-{VER}.dist-info"
    d.mkdir()
    (d / "METADATA").write_bytes(release.dist_info_metadata(VER))
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); from importlib.metadata import version; "
        "print(version('autohotfix'))"
    )
    r = subprocess.run([sys.executable, "-I", "-c", code, str(tmp_path)], capture_output=True,
                       text=True, check=False, timeout=60)  # fmt: skip
    assert r.returncode == 0 and r.stdout.strip() == VER, r.stderr


@pytest.mark.parametrize(
    "how",
    ["missing", "other version", "extra line", "second dist-info", "symlink"],
)
def test_manifest_refuses_a_bad_dist_info(tmp_path, how):
    b = make_build(tmp_path)
    opt = b["root"] / "opt" / "autohotfix"
    meta = opt / f"autohotfix-{VER}.dist-info" / "METADATA"
    if how == "missing":
        meta.unlink()
    elif how == "other version":
        meta.write_bytes(release.dist_info_metadata("9.9.9"))
    elif how == "extra line":
        meta.write_bytes(release.dist_info_metadata(VER) + b"Requires-Dist: x\n")
    elif how == "second dist-info":
        (opt / "autohotfix-9.9.9.dist-info").mkdir()
        (opt / "autohotfix-9.9.9.dist-info" / "METADATA").write_bytes(
            release.dist_info_metadata("9.9.9")
        )
    else:
        real = tmp_path / "meta"
        real.write_bytes(meta.read_bytes())
        meta.unlink()
        meta.symlink_to(real)
    assert release.main(manifest_args(b)) == 1
    assert not (b["out"] / "manifest.json").exists()


def test_manifest_missing_apk_is_did_not_run(tmp_path):
    b = make_build(tmp_path)
    (b["cache"] / "musl-1.2.5-r10.0a1b2c3d.apk").unlink()
    assert release.main(manifest_args(b)) == 2
    assert not (b["out"] / "manifest.json").exists()


def test_manifest_metapackage_needs_no_cached_apk(tmp_path):
    b = make_build(tmp_path)
    (b["cache"] / "alpine-base-3.24.0-r0.0a1b2c3d.apk").unlink()  # no R: lines: a metapackage
    assert release.main(manifest_args(b)) == 0
    m = json.loads((b["out"] / "manifest.json").read_text())
    base = next(p for p in m["packages"] if p["name"] == "alpine-base")
    assert base["apk_sha256"] is None and base["apk_checksum"] == "Q1aaa="


def test_manifest_package_with_files_and_no_cached_apk_is_did_not_run(tmp_path):
    b = make_build(tmp_path)
    (b["cache"] / "python3-3.12.9-r1.0a1b2c3d.apk").unlink()
    assert release.main(manifest_args(b)) == 2
    assert not (b["out"] / "manifest.json").exists()


def test_manifest_package_without_checksum_is_did_not_run(tmp_path, capsys):
    b = make_build(tmp_path)
    db = b["root"] / "lib" / "apk" / "db" / "installed"
    db.write_text(db.read_text().replace("C:Q1ccc=\n", ""))
    assert release.main(manifest_args(b)) == 2
    assert "musl" in capsys.readouterr().err
    assert not (b["out"] / "manifest.json").exists()


def test_manifest_refuses_placeholder_or_bad_version(tmp_path):
    b = make_build(tmp_path)
    for f in b["out"].iterdir():
        f.rename(f.with_name(f.name.replace(VER, "1.2")))
    assert release.main(manifest_args(b)) == 2


def test_version_regex():
    for good in ("0.0.1", "1.2.3", "10.20.30"):
        assert release.VERSION_RE.fullmatch(good)
    for bad in ("1.2", "1.2.3-rc1", "v1.2.3", "1.2.3\n", "../1.2.3"):
        assert not release.VERSION_RE.fullmatch(bad)


# --- sums ---


def test_sums_lists_release_files_and_manifest_sorted(tmp_path, nodeny):
    b = make_build(tmp_path)
    assert release.main(manifest_args(b)) == 0
    (b["out"] / f"autohotfix-{VER}-system-patchtest.qcow2").write_bytes(b"test only")
    assert release.main(["sums", str(b["out"])]) == 0
    rows = (b["out"] / "SHA256SUMS").read_text().splitlines()
    names = [r.split("  ", 1)[1] for r in rows]
    assert names == sorted([*release.release_names(VER), "manifest.json", "THIRD-PARTY.txt"])
    for r in rows:
        h, n = r.split("  ", 1)
        assert h == sha((b["out"] / n).read_bytes())
    assert "patchtest" not in "\n".join(rows)


def test_sums_refuses_leaky_ovf(tmp_path, nodeny):
    leaky = render_test_ovf().replace(
        "<Annotation>", f"<Annotation>built on {ip('10', '1', '2', '3')} "
    )
    assert leaky != render_test_ovf()
    b = make_build(tmp_path, ovf_text=leaky)
    assert release.main(manifest_args(b)) == 0
    assert release.main(["sums", str(b["out"])]) == 1
    assert not (b["out"] / "SHA256SUMS").exists()


def test_sums_refuses_release_file_changed_after_manifest(tmp_path, nodeny):
    b = make_build(tmp_path)
    assert release.main(manifest_args(b)) == 0
    (b["out"] / f"autohotfix-{VER}-data.qcow2").write_bytes(b"other")
    assert release.main(["sums", str(b["out"])]) == 1
    assert not (b["out"] / "SHA256SUMS").exists()


def test_sums_without_denylist_is_did_not_run(tmp_path, monkeypatch):
    monkeypatch.delenv("AUTOHOTFIX_LEAK_NO_DENYLIST", raising=False)
    monkeypatch.setenv("AUTOHOTFIX_DENYLIST", str(tmp_path / "missing.txt"))
    b = make_build(tmp_path)
    assert release.main(manifest_args(b)) == 0
    assert release.main(["sums", str(b["out"])]) == 2
    assert not (b["out"] / "SHA256SUMS").exists()


def test_sums_denylist_entry_is_refused(tmp_path, monkeypatch):
    dl = tmp_path / "dl.txt"
    dl.write_text("# private\nsecret-lab-name\n")
    monkeypatch.setenv("AUTOHOTFIX_DENYLIST", str(dl))
    monkeypatch.delenv("AUTOHOTFIX_LEAK_NO_DENYLIST", raising=False)
    b = make_build(
        tmp_path, ovf_text=render_test_ovf().replace("<Annotation>", "<Annotation>secret-lab-name ")
    )
    assert release.main(manifest_args(b)) == 0
    assert release.main(["sums", str(b["out"])]) == 1


# --- sign and verify (real ssh-keygen, throwaway keys) ---


def keypair(tmp_path: Path, name: str = "k") -> tuple[Path, Path]:
    key = tmp_path / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)],
        check=True,
        stdin=subprocess.DEVNULL,
    )
    pub = key.with_suffix(".pub").read_text().split()
    signers = tmp_path / f"{name}.allowed_signers"
    signers.write_text(
        f'release@autohotfix.com namespaces="autohotfix-release" {pub[0]} {pub[1]}\n'
    )
    return key, signers


def signed_release(tmp_path: Path) -> tuple[dict[str, Path], Path]:
    b = make_build(tmp_path)
    assert release.main(manifest_args(b)) == 0
    assert release.main(["sums", str(b["out"])]) == 0
    key, signers = keypair(tmp_path)
    assert release.main(["sign", str(b["out"]), "--key", str(key)]) == 0
    assert (b["out"] / "SHA256SUMS.sig").read_text().startswith("-----BEGIN SSH SIGNATURE-----")
    return b, signers


@NEEDS_SSH_KEYGEN
def test_sums_and_verify_roundtrip(tmp_path, nodeny, capsys):
    b, signers = signed_release(tmp_path)
    assert release.main(["verify", str(b["out"]), "--allowed-signers", str(signers)]) == 0
    assert "OK" in capsys.readouterr().out


def test_sign_runs_exactly_the_documented_argv(tmp_path, monkeypatch):
    (tmp_path / "SHA256SUMS").write_text("x  y\n")
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"], seen["cwd"] = argv, kw.get("cwd")
        assert "shell" not in kw or kw["shell"] is False
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(release.subprocess, "run", fake_run)
    monkeypatch.setattr(release.shutil, "which", lambda _n: "/usr/bin/ssh-keygen")
    assert release.main(["sign", str(tmp_path), "--key", "K"]) == 0
    assert seen["argv"] == [
        "ssh-keygen", "-Y", "sign", "-n", "autohotfix-release", "-f", str(Path("K").resolve()), "SHA256SUMS",
    ]  # fmt: skip
    assert Path(seen["cwd"]) == tmp_path


@NEEDS_SSH_KEYGEN
def test_verify_detects_tampered_file(tmp_path, nodeny, capsys):
    b, signers = signed_release(tmp_path)
    name = f"autohotfix-{VER}-system.qcow2"
    (b["out"] / name).write_bytes(b"tampered")
    assert release.main(["verify", str(b["out"]), "--allowed-signers", str(signers)]) == 1
    assert name in capsys.readouterr().out


@NEEDS_SSH_KEYGEN
def test_verify_detects_tampered_sums(tmp_path, nodeny):
    b, signers = signed_release(tmp_path)
    sums = b["out"] / "SHA256SUMS"
    sums.write_text(sums.read_text().replace("manifest.json", "manifest.jsom"))
    assert release.main(["verify", str(b["out"]), "--allowed-signers", str(signers)]) == 1


@NEEDS_SSH_KEYGEN
def test_verify_wrong_namespace_fails(tmp_path, nodeny):
    b, signers = signed_release(tmp_path)
    key = tmp_path / "k"
    (b["out"] / "SHA256SUMS.sig").unlink()
    subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-n", "other-namespace", "-f", str(key), "SHA256SUMS"],
        cwd=b["out"],
        check=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    assert release.main(["verify", str(b["out"]), "--allowed-signers", str(signers)]) == 1


@NEEDS_SSH_KEYGEN
def test_verify_wrong_key_fails(tmp_path, nodeny):
    b, _signers = signed_release(tmp_path)
    _key2, signers2 = keypair(tmp_path, "other")
    assert release.main(["verify", str(b["out"]), "--allowed-signers", str(signers2)]) == 1


@NEEDS_SSH_KEYGEN
def test_verify_missing_sig_or_signers_is_did_not_run(tmp_path, nodeny):
    b, signers = signed_release(tmp_path)
    assert release.main(["verify", str(b["out"]), "--allowed-signers", str(tmp_path / "no")]) == 2
    (b["out"] / "SHA256SUMS.sig").unlink()
    assert release.main(["verify", str(b["out"]), "--allowed-signers", str(signers)]) == 2


def test_verify_without_ssh_keygen_is_did_not_run(tmp_path, monkeypatch):
    for n in ("SHA256SUMS", "SHA256SUMS.sig", "signers"):
        (tmp_path / n).write_text("x\n")
    monkeypatch.setattr(release.shutil, "which", lambda _n: None)
    assert (
        release.main(["verify", str(tmp_path), "--allowed-signers", str(tmp_path / "signers")]) == 2
    )


# --- compare ---


def test_compare_ignores_release_bytes(tmp_path, capsys):
    b = make_build(tmp_path)
    assert release.main(manifest_args(b)) == 0
    a = tmp_path / "a.json"
    shutil.copy(b["out"] / "manifest.json", a)
    (b["out"] / f"autohotfix-{VER}-system.qcow2").write_bytes(b"rebuilt, other bytes")
    assert release.main(manifest_args(b)) == 0
    c = b["out"] / "manifest.json"
    assert a.read_bytes() != c.read_bytes()
    assert release.main(["compare", str(a), str(c)]) == 0
    (b["root"] / "usr" / "bin" / "autohotfix").write_text("#!/bin/sh\nother\n")
    assert release.main(manifest_args(b)) == 0
    capsys.readouterr()
    assert release.main(["compare", str(a), str(c)]) == 1
    out = capsys.readouterr().out
    assert "/usr/bin/autohotfix" in out
    assert "/etc/hostname" not in out


def test_compare_names_a_package_difference(tmp_path, capsys):
    m = {"version": VER, "alpine_branch": "v3.24", "added_files": [], "release_files": []}
    a, c = tmp_path / "a.json", tmp_path / "c.json"
    pk = {"name": "musl", "version": "1.2.5-r10", "apk_sha256": "0" * 64}
    a.write_text(json.dumps({**m, "packages": [pk]}))
    c.write_text(json.dumps({**m, "packages": [{**pk, "version": "1.2.5-r11"}]}))
    assert release.main(["compare", str(a), str(c)]) == 1
    out = capsys.readouterr().out
    assert "1.2.5-r10" in out and "1.2.5-r11" in out


def test_compare_names_an_apk_checksum_difference(tmp_path, capsys):
    m = {"version": VER, "alpine_branch": "v3.24", "added_files": [], "release_files": []}
    a, c = tmp_path / "a.json", tmp_path / "c.json"
    pk = {"name": "musl", "version": "1.2.5-r10", "apk_sha256": None, "apk_checksum": "Q1aaa="}
    a.write_text(json.dumps({**m, "packages": [pk]}))
    c.write_text(json.dumps({**m, "packages": [{**pk, "apk_checksum": "Q1zzz="}]}))
    assert release.main(["compare", str(a), str(c)]) == 1
    out = capsys.readouterr().out
    assert "Q1aaa=" in out and "Q1zzz=" in out


def test_compare_unreadable_is_did_not_run(tmp_path):
    assert release.main(["compare", str(tmp_path / "x"), str(tmp_path / "y")]) == 2


@pytest.mark.parametrize("where", ["system.qcow2", "data.qcow2", "ova"])
def test_sums_refuses_text_left_in_a_disk(tmp_path, monkeypatch, capsys, where):
    deny = tmp_path / "deny.txt"
    deny.write_text("secret-site\n")
    monkeypatch.setenv("AUTOHOTFIX_DENYLIST", str(deny))
    monkeypatch.delenv("AUTOHOTFIX_LEAK_NO_DENYLIST", raising=False)
    b = make_build(tmp_path)
    if where == "ova":
        monkeypatch.setattr(
            disk_scan, "to_raw",
            lambda src, fmt, dst: dst.write_bytes(b"Secret-Site" if fmt == "vmdk" else b"ok"),
        )  # fmt: skip
    else:
        (b["out"] / f"autohotfix-{VER}-{where}").write_bytes(b"\0\0Secret-Site\0")
    assert release.main(manifest_args(b)) == 0
    assert release.main(["sums", str(b["out"])]) == 1
    out = capsys.readouterr()
    assert where in out.out and "denylist entry" in out.out
    assert "secret-site" not in (out.out + out.err).lower()
    assert not (b["out"] / "SHA256SUMS").exists()


def test_sums_whose_disk_scan_cannot_run_writes_nothing(tmp_path, nodeny, monkeypatch):
    b = make_build(tmp_path)
    assert release.main(manifest_args(b)) == 0

    def broken(*_a):
        raise disk_scan.DidNotRun("no qemu-img")

    monkeypatch.setattr(disk_scan, "to_raw", broken)
    assert release.main(["sums", str(b["out"])]) == 2
    assert not (b["out"] / "SHA256SUMS").exists()


# --- build.sh, statically (it runs only as root on the disposable build VM) ---


def build_sh() -> str:
    return BUILD_SH.read_text()


def code(s: str) -> str:
    """build.sh without comments."""
    return "\n".join(ln for ln in s.splitlines() if not ln.lstrip().startswith("#"))


def test_build_sh_refuses_bad_tool_hash():
    r = subprocess.run(["sh", "-n", str(BUILD_SH)], check=False, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    s = code(build_sh())
    check = re.search(r"sha256sum -c", s)
    assert check, "the tool's sha256 is checked"
    assert "ALPINE_MAKE_VM_IMAGE_SHA256" in s[: check.end() + 200]
    first_exec = s.index('"$TOOL"')
    chmod = s.index("chmod")
    assert check.start() < chmod and check.start() < first_exec
    # the fetch names the pinned commit, never a branch
    assert re.search(r"alpine-make-vm-image/\$\{?ALPINE_MAKE_VM_IMAGE_COMMIT\}?/", s)
    assert "/master/" not in s


def test_build_sh_guards():
    s = code(build_sh())
    assert s.startswith("#!/bin/sh") or build_sh().startswith("#!/bin/sh")
    assert "set -eu" in s
    assert re.search(r'id -u\)?"?\s*-ne?\s*0|"\$\(id -u\)" != 0|id -u\)" -ne 0', s)
    assert "PLACEHOLDER" in s
    assert "^[0-9]+\\.[0-9]+\\.[0-9]+$" in s
    assert "--fs-skel-dir" not in s and "-S " not in s.replace("set -", "")  # R24
    assert "--script-chroot" in s
    assert "--write-pins" in s and "--patchtest" in s
    assert re.search(r"trap .*cleanup", s)
    assert "qemu-nbd --read-only" in s and "qemu-nbd --disconnect" in s
    assert "denylisted text found in" in s
    assert "subformat=streamOptimized" in s
    assert "qemu-img create -f qcow2" in s and "8G" in s
    assert "--image-size 2G" in s and "--image-format qcow2" in s


def test_build_sh_wipes_free_space_and_scans_the_raw_disk_before_any_copy():
    """The tool leaves the build machine's resolver file in a freed block: zero the free blocks,
    then scan the raw disk, before the OVA and the test image are made from it."""
    s = code(build_sh())
    built = s.index('die "alpine-make-vm-image failed"')
    wipe = s.index('\nwipe_free "$SYS"')
    scan = s.index('tools.release scan-disk "$SYS"')
    assert built < wipe < scan < s.index("subformat=streamOptimized")
    assert scan < s.index('cp "$SYS" "$PT"')
    assert re.search(r'AUTOHOTFIX_DENYLIST="\$DENY" python3 -m tools\.release scan-disk', s)
    assert re.search(r'^need="[^"]*\bzerofree\b', s, re.MULTILINE)
    fn = s[s.index("wipe_free() {") :]
    fn = fn[: fn.index("\n}")]
    assert "zerofree" in fn and "die" in fn and "mount " not in fn


def deny_check_body() -> str:
    s = code(build_sh())
    seg = s[s.index("deny_check() {") :]
    return seg[: seg.index("\n}") + 2]


def test_build_sh_never_prints_denylist_lines():
    seg = deny_check_body()
    assert "grep -lFi -f" in seg
    assert "cat " not in seg


def test_deny_check_scans_regular_files_and_fails_closed():
    seg = deny_check_body()
    assert "find $dirs -type f -exec sh -c 'grep -lFi -f" in seg
    assert '"$rc" -le 1' in seg and "positive control setup failed" in seg
    assert "grep -r" not in seg and "grep -rl" not in seg
    assert not re.search(r"find\s+-L|\s-L\s|-follow", seg)
    assert "2>" in seg and "deny.err" in seg and "-s " in seg
    assert "the denylist check did not run" in seg
    assert "positive control" in seg and "probe" in seg
    assert seg.index("positive control") < seg.index("-type f")


def test_build_sh_t13_minors():
    s = code(build_sh())
    assert "mountpoint -q" in s and "was kept" in s
    assert re.search(r'^need="[^"]*\bmountpoint\b', s, re.MULTILINE)
    assert "| tar -x" not in s and "git archive of HEAD failed" in s
    pt = s[s.index("make_patchtest() {") :]
    assert pt.index("rm -f /etc/apk/cache") < pt.index("abuild")


def _patchtest() -> str:
    s = code(build_sh())
    seg = s[s.index("make_patchtest() {") :]
    return seg[: seg.index("\n}") + 2]


def _block(body: str, start: str, end: str) -> str:
    i = body.index(start)
    return body[i : body.index(end, i) + len(end)]


@pytest.mark.parametrize(
    "apkbuild, want",
    [
        ('pkgname=chrony\noptions="net"\n', 'options="!check net"'),
        ("pkgname=chrony\n", 'options="!check"'),
    ],
)
def test_patchtest_skips_chronys_own_checks(tmp_path, apkbuild, want):
    """R30: the APKBUILD gets !check after the pkgrel bump (chrony's system tests fail in a VM)."""
    pt = _patchtest()
    block = _block(pt, "\tif grep -q '^options=\"'", "\tfi\n")
    assert pt.index("pkgrel=$((pkgrel + 1))") < pt.index(block) < pt.index("abuild -F -r")
    f = tmp_path / "APKBUILD"
    f.write_text(apkbuild)
    r = subprocess.run(["sh", "-euc", block], env={"apkbuild": str(f), "PATH": os.environ["PATH"]},
                       capture_output=True, text=True, check=False, timeout=30)  # fmt: skip
    assert r.returncode == 0, r.stderr
    rows = [ln for ln in f.read_text().splitlines() if ln.startswith("options=")]
    assert rows == [want]


def _key_block() -> str:
    return _block(_patchtest(), '\tset -- "$ABUILD_USERDIR"/*.rsa.pub\n', "\tHOSTKEY=\n")


@pytest.mark.parametrize("abuild_rc", [0, 1])
def test_patchtest_trusts_the_throwaway_key_only_during_abuild(tmp_path, abuild_rc):
    """R30: the key sits in the host's /etc/apk/keys while abuild runs, and is gone afterwards on
    success AND on failure (where the script dies)."""
    keys, user, bin_ = tmp_path / "keys", tmp_path / "abuild-conf", tmp_path / "bin"
    for d in (keys, user, bin_, tmp_path / "ab/aports/main/chrony"):
        d.mkdir(parents=True)
    (user / "throwaway-1.rsa.pub").write_text("PUB\n")
    seen = tmp_path / "seen"
    (bin_ / "abuild").write_text(f"#!/bin/sh\nls {keys} > {seen}\nexit {abuild_rc}\n")
    (bin_ / "abuild").chmod(0o755)
    block = _key_block().replace("/etc/apk/keys", str(keys))
    script = 'die() { echo "die: $*" >&2; exit 1; }\nHOSTKEY=\n' + block + "echo done\n"
    r = subprocess.run(
        ["sh", "-euc", script],
        env={"ABUILD_USERDIR": str(user), "ab": str(tmp_path / "ab"),
             "PATH": f"{bin_}:{os.environ['PATH']}"},
        capture_output=True, text=True, check=False, timeout=30,
    )  # fmt: skip
    assert seen.read_text().split() == ["throwaway-1.rsa.pub"], "trusted while abuild ran"
    assert list(keys.iterdir()) == [], "the host key is removed"
    if abuild_rc:
        assert r.returncode == 1 and "chrony rebuild failed" in r.stderr
    else:
        assert r.returncode == 0 and r.stdout.strip() == "done", r.stderr


def test_patchtest_host_key_never_replaces_and_cleanup_removes_it():
    blk = _key_block()
    assert "already exists" in blk and blk.index("already exists") < blk.index('cp "$1"')
    s = code(build_sh())
    cleanup = s[s.index("cleanup() {") :]
    cleanup = cleanup[: cleanup.index("\n}")]
    assert '[ -n "$HOSTKEY" ] && rm -f "$HOSTKEY"' in cleanup  # killed mid-abuild too
    assert re.search(r"(?m)^HOSTKEY=$", s[: s.index("cleanup() {")])


def test_patchtest_keeps_only_the_local_repo():
    """R28/R33: the lab boot has no egress; remote repos would fail apk update and the job."""
    pt = _patchtest()
    assert 'echo /srv/patchtest >"$MNT/etc/apk/repositories"' in pt
    assert '>>"$MNT/etc/apk/repositories"' not in pt
    assert "R33" in build_sh()


def test_deny_scan_pipeline_ignores_symlinks_and_finds_regular_files(tmp_path):
    """The exact find/grep shape of deny_check, on the host's GNU grep (the builder has busybox)."""
    img, outside = tmp_path / "img", tmp_path / "outside"
    (img / "etc").mkdir(parents=True)
    outside.mkdir()
    (outside / "leak").write_text("SECRETWORD here\n")
    (img / "etc" / "mtab").symlink_to("../proc/self/mounts")  # dangling
    (img / "etc" / "link").symlink_to(outside / "leak")
    (img / "etc" / "hit").write_text("has secretword inside\n")
    pat = tmp_path / "pat"
    pat.write_text("SecretWord\n")
    r = subprocess.run(
        ["sh", "-c", 'cd "$1" && find etc -type f -exec grep -lFi -f "$2" {} +', "sh", str(img), str(pat)],
        check=False, capture_output=True, text=True,
    )  # fmt: skip
    assert r.stdout.split() == ["etc/hit"]
    assert r.stderr == ""
    assert r.returncode in (0, 1)


def _scan_line() -> str:
    m = re.search(r"\(cd \"\$MNT\" && (find \$dirs .*? \{\} \+)\)", build_sh())
    assert m, "the scan line is in build.sh"
    return m.group(1)


@pytest.mark.parametrize("fake", ["exit 2", "kill -9 $$"])
def test_deny_scan_grep_failure_writes_stderr(tmp_path, fake):
    """A grep that fails (status above 1, or killed) must leave stderr non-empty: did-not-run."""
    img, bindir = tmp_path / "img", tmp_path / "bin"
    (img / "etc").mkdir(parents=True)
    (img / "etc" / "f").write_text("nothing\n")
    bindir.mkdir()
    (bindir / "grep").write_text(f"#!/bin/sh\n{fake}\n")
    (bindir / "grep").chmod(0o755)
    pat = tmp_path / "pat"
    pat.write_text("SecretWord\n")
    script = f'cd "$1" && dirs=etc && pat="$2" && {_scan_line()}'
    r = subprocess.run(
        ["sh", "-c", script, "sh", str(img), str(pat)],
        check=False, capture_output=True, text=True,
        env={**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}"},
    )  # fmt: skip
    assert "grep exit" in r.stderr
    assert r.stdout == ""


def test_deny_scan_real_line_clean_and_hit(tmp_path):
    img = tmp_path / "img"
    (img / "etc").mkdir(parents=True)
    (img / "etc" / "f").write_text("nothing\n")
    pat = tmp_path / "pat"
    pat.write_text("SecretWord\n")
    script = f'cd "$1" && dirs=etc && pat="$2" && {_scan_line()}'
    run = lambda: subprocess.run(
        ["sh", "-c", script, "sh", str(img), str(pat)], check=False, capture_output=True, text=True
    )
    r = run()
    assert (r.stdout, r.stderr) == ("", "")
    (img / "etc" / "g").write_text("a secretword\n")
    r = run()
    assert r.stdout.split() == ["etc/g"] and r.stderr == ""


def test_sign_resolves_relative_key(tmp_path, monkeypatch):
    out = tmp_path / "out"
    out.mkdir()
    (out / "SHA256SUMS").write_text("x  y\n")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(release.subprocess, "run", fake_run)
    monkeypatch.setattr(release.shutil, "which", lambda _n: "/usr/bin/ssh-keygen")
    assert release.main(["sign", str(out), "--key", "k/id"]) == 0
    assert seen["argv"][seen["argv"].index("-f") + 1] == str(elsewhere / "k" / "id")


def test_build_sh_refuses_a_version_other_than_pyproject(tmp_path):
    """R32: the version argument must equal pyproject.toml's, checked before anything else runs
    (it dies before the root and Alpine checks, so this is safe to run here)."""
    out = tmp_path / "out"
    r = subprocess.run(["sh", str(BUILD_SH), "9.9.9", str(out)], capture_output=True, text=True,
                       check=False, timeout=60)  # fmt: skip
    assert r.returncode == 1
    assert "does not match pyproject.toml" in r.stderr, r.stderr
    assert not out.exists()


def test_build_sh_version_check_reads_pyproject_without_importing():
    s = code(build_sh())
    i = s.index("pyproject.toml")
    assert i < s.index("id -u") and i < s.index("mkdir -p")
    assert "import" not in s[i - 300 : i + 300]
    assert re.search(r"git -C \"\$REPO\" status --porcelain .*pyproject\.toml", s)


def test_pyproject_version_is_the_release_version():
    # Version-agnostic since releases became automatic (autohotfix-release bumps pyproject and
    # the current-release lines together): one plain X.Y.Z version line, and every documented
    # current-release line names exactly that version.
    from tools import release_lines

    text = (REPO / "pyproject.toml").read_text()
    found = re.findall(r'(?m)^version = "([0-9]+\.[0-9]+\.[0-9]+)"$', text)
    assert len(found) == 1
    assert release_lines.check(REPO, found[0]) == []


def test_build_sh_stages_the_version_for_setup_sh():
    s = code(build_sh())
    assert 'printf \'%s\\n\' "$VERSION" >"$STAGE/app/VERSION"' in s


def test_setup_sh_writes_the_dist_info(tmp_path):
    """R32: setup.sh writes exactly release.dist_info_metadata(<version>) from STAGE/app/VERSION.
    The block is run on its own with /opt/autohotfix re-rooted under tmp_path."""
    s = (REPO / "image" / "setup.sh").read_text()
    m = re.search(r"(?ms)^# --- the version.*?^# --- end version ---$", s)
    assert m, "setup.sh has the version block"
    block = m.group(0).replace("/opt/autohotfix", str(tmp_path / "opt"))
    stage = tmp_path / "stage"
    (stage / "app").mkdir(parents=True)
    (tmp_path / "opt").mkdir()
    (stage / "app" / "VERSION").write_text("0.1.0\n")
    r = subprocess.run(["sh", "-euc", block, "sh"], env={"STAGE": str(stage), "PATH": os.environ["PATH"]},
                       capture_output=True, text=True, check=False, timeout=60)  # fmt: skip
    assert r.returncode == 0, r.stderr
    meta = tmp_path / "opt" / release.dist_info_name("0.1.0")
    assert meta.read_bytes() == release.dist_info_metadata("0.1.0")
    for bad in ("0.1\n", "", "0.1.0 x\n", "../1.2.3\n"):
        shutil.rmtree(tmp_path / "opt")
        (tmp_path / "opt").mkdir()
        (stage / "app" / "VERSION").write_text(bad)
        r = subprocess.run(["sh", "-euc", block, "sh"], env={"STAGE": str(stage), "PATH": os.environ["PATH"]},
                           capture_output=True, text=True, check=False, timeout=60)  # fmt: skip
        assert r.returncode != 0, bad
        assert not list((tmp_path / "opt").iterdir()), bad


def test_setup_sh_compileall_checked_hash():
    s = (REPO / "image" / "setup.sh").read_text()
    assert "python3 -m compileall -q --invalidation-mode checked-hash /opt/autohotfix" in s


def test_gitignore_has_image_out():
    assert "/image/out/" in (REPO / ".gitignore").read_text().splitlines()


# --- final review I3: an unreadable denylist stops the build (the same rule as release.py) ---


def _deny_check_run(tmp_path, env_extra):
    body = deny_check_body()
    script = 'die() { echo "build.sh: $*" >&2; exit 1; }\n' + body + "\ndeny_check\necho done\n"
    env = {"PATH": os.environ["PATH"], "DENY": str(tmp_path / "missing" / "denylist.txt"),
           "WORK": str(tmp_path)}  # fmt: skip
    env.update(env_extra)
    return subprocess.run(
        ["sh", "-euc", script], env=env, capture_output=True, text=True, check=False, timeout=30
    )


def test_unreadable_denylist_stops_the_build(tmp_path):
    r = _deny_check_run(tmp_path, {})
    assert r.returncode == 1 and "done" not in r.stdout
    assert "the denylist is not readable" in r.stderr
    assert "AUTOHOTFIX_LEAK_NO_DENYLIST=1" in r.stderr  # says how to build without it


def test_unreadable_denylist_with_the_opt_out_warns_and_goes_on(tmp_path):
    r = _deny_check_run(tmp_path, {"AUTOHOTFIX_LEAK_NO_DENYLIST": "1"})
    assert r.returncode == 0 and r.stdout.strip() == "done", r.stderr
    assert "WARNING" in r.stderr and "skipped" in r.stderr


@pytest.mark.parametrize("value", ["0", "", "yes", "true"])
def test_only_the_exact_opt_out_value_skips(tmp_path, value):
    r = _deny_check_run(tmp_path, {"AUTOHOTFIX_LEAK_NO_DENYLIST": value})
    assert r.returncode == 1 and "the denylist is not readable" in r.stderr


def test_build_sh_static_denylist_rule():
    seg = deny_check_body()
    assert '"${AUTOHOTFIX_LEAK_NO_DENYLIST:-}" = 1' in seg
    assert 'die "the denylist is not readable' in seg
    assert seg.index('[ ! -r "$DENY" ]') < seg.index("AUTOHOTFIX_LEAK_NO_DENYLIST")


# --- the third-party notice (p27 G5 I, launch review r8) ---


def test_manifest_writes_the_third_party_notice_from_the_apk_database(tmp_path):
    """Every package of the image with its version and its apk `L:` license (unknown when the
    package names none), the release's own license, and where the sources are at that branch."""
    b = make_build(tmp_path)
    assert release.main(manifest_args(b)) == 0
    text = (b["out"] / release.THIRD_PARTY).read_text()
    rows = [ln.split() for ln in text.splitlines() if ln.startswith("  ") and "://" not in ln]
    assert rows == [
        ["alpine-base", "3.24.0-r0", "(no", "license", "recorded)"],
        ["musl", "1.2.5-r10", "MIT"],
        ["python3", "3.12.9-r1", "PSF-2.0"],
    ]
    assert "https://gitlab.alpinelinux.org/alpine/aports/-/tree/3.24-stable" in text
    assert "https://distfiles.alpinelinux.org/distfiles/v3.24/" in text
    assert "AGPL-3.0-only" in text and f"autohotfix {VER}" in text
    first = (b["out"] / release.THIRD_PARTY).read_bytes()
    assert release.main(manifest_args(b)) == 0
    assert (b["out"] / release.THIRD_PARTY).read_bytes() == first  # deterministic


def test_sums_needs_the_third_party_notice(tmp_path, nodeny):
    b = make_build(tmp_path)
    assert release.main(manifest_args(b)) == 0
    (b["out"] / release.THIRD_PARTY).unlink()
    assert release.main(["sums", str(b["out"])]) == 2
    assert not (b["out"] / "SHA256SUMS").exists()


def test_build_sh_publishes_the_third_party_notice():
    """p27 G5 I: build.sh refuses an outdir that already has THIRD-PARTY.txt and moves the one
    `release.py manifest` wrote into the outdir with the other release files."""
    s = code(build_sh())
    guard = re.search(r'for f in "\$SYS_NAME"[^\n]*SHA256SUMS\.sig; do', s)
    assert guard and "THIRD-PARTY.txt" in guard.group(0)
    move = re.search(r'for f in "\$SYS_NAME" "\$DATA_NAME" "\$OVA_NAME" manifest\.json[^\n]*', s)
    assert move and "THIRD-PARTY.txt" in move.group(0)
