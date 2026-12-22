# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Release files for the appliance image: OVA, manifest, SHA256SUMS, signature (0078 r9 r10).

Usage: python -m tools.release <command> ...

  ova <dir> --version V --template T --system-size N --data-size N
      Renders the OVF from the two streamOptimized VMDKs in <dir>, writes the .mf and the tar
      (.ovf first, then .mf, system, data) as autohotfix-<V>.ova. Called by image/build.sh.
  manifest <outdir> --alpine-branch B --packages packages.txt --overlay image/rootfs
           --app autohotfix --image-root MNT --apk-cache DIR
      Writes <outdir>/manifest.json and <outdir>/THIRD-PARTY.txt (every package with its version
      and apk license, and where Alpine's sources are) from the built image mounted read-only at
      MNT. Refuses a pin
      that does not match, an overlay or app file that differs from the source, a package
      with files but no .apk in the cache, or one with no C: checksum. A package with no files
      and no cached .apk (an apk v3 metapackage) gets apk_sha256 null (R26). Sorted keys, sorted lists, no timestamps.
  sums <outdir>
      Leak-gates manifest.json, the OVA's .ovf and the raw bytes of every disk (free blocks
      included: tools/disk_scan.py, needs qemu-img), checks the release files against the
      manifest, then writes SHA256SUMS (the release files, manifest.json, THIRD-PARTY.txt).
  scan-disk <image.qcow2>
      The same raw-disk scan on one image. Called by image/build.sh.
  sign <outdir> --key K
      ssh-keygen -Y sign -n autohotfix-release -f K SHA256SUMS (a separate step; builds never sign).
  verify <outdir> --allowed-signers F
      The signature, then every line of SHA256SUMS.
  compare <manifest-a> <manifest-b>
      Equal packages and added_files (release_files may differ), else the differing entries.

Exit codes: 0 ok, 1 refused or a mismatch (named), 2 did not run (an input missing or
unreadable, a tool absent).
"""

from __future__ import annotations

import argparse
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

from tools import disk_scan, leak_gate

VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
NAMESPACE = "autohotfix-release"
PRINCIPAL = "release@autohotfix.com"
SUMS = "SHA256SUMS"
SIG = "SHA256SUMS.sig"
MANIFEST = "manifest.json"
THIRD_PARTY = "THIRD-PARTY.txt"
PLACEHOLDERS = (
    "@VERSION@",
    "@SYSTEM_SIZE@",
    "@DATA_SIZE@",
    "@SYSTEM_FILE_SIZE@",
    "@DATA_FILE_SIZE@",
)
# Overlay files that setup.sh appends to an Alpine file instead of installing as themselves.
FRAGMENTS = {"etc/fstab.autohotfix": "etc/fstab"}
APP_DIR = "opt/autohotfix"
WRAPPER = "usr/bin/autohotfix"
REPO = Path(__file__).resolve().parents[1]


class Refused(Exception):
    """Exit 1: a mismatch or a refusal, named in the message."""


class DidNotRun(Exception):
    """Exit 2: an input is missing or unreadable, or a tool is absent."""


def _version(v: str) -> str:
    if not VERSION_RE.fullmatch(v):
        raise ValueError(f"version {v!r} is not MAJOR.MINOR.PATCH")
    return v


def release_names(version: str) -> list[str]:
    """The published files, in no particular order (SHA256SUMS sorts them)."""
    v = _version(version)
    return [f"autohotfix-{v}-system.qcow2", f"autohotfix-{v}-data.qcow2", f"autohotfix-{v}.ova"]


def ova_members(version: str) -> list[str]:
    """The OVA's tar order: the OVF first (the OVA rule), then the .mf, system, data."""
    v = _version(version)
    return [
        f"autohotfix-{v}.ovf",
        f"autohotfix-{v}.mf",
        f"autohotfix-{v}-system.vmdk",
        f"autohotfix-{v}-data.vmdk",
    ]


def render_ovf(
    template: str,
    version: str,
    system_size: int,
    data_size: int,
    system_file_size: int,
    data_file_size: int,
) -> str:
    values = {
        "@VERSION@": _version(version),
        "@SYSTEM_SIZE@": str(int(system_size)),
        "@DATA_SIZE@": str(int(data_size)),
        "@SYSTEM_FILE_SIZE@": str(int(system_file_size)),
        "@DATA_FILE_SIZE@": str(int(data_file_size)),
    }
    out = template
    for k, v in values.items():
        out = out.replace(k, v)
    left = re.findall(r"@[A-Z_]+@", out)
    if left:
        raise ValueError(f"unknown placeholder(s) left in the OVF template: {sorted(set(left))}")
    return out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError as exc:
        raise DidNotRun(f"cannot read {path}: {exc}") from exc
    return h.hexdigest()


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    with tmp.open("wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


# --- ova ---


def _tarinfo(name: str, size: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size, info.mtime, info.mode = size, 0, 0o644
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def cmd_ova(a: argparse.Namespace) -> int:
    d = Path(a.dir)
    ovf_name, mf_name, sys_name, data_name = ova_members(a.version)
    ova = d / f"autohotfix-{a.version}.ova"
    if ova.exists():
        raise DidNotRun(f"{ova} already exists; refusing to overwrite it")
    vmdks = [d / sys_name, d / data_name]
    for p in vmdks:
        if not p.is_file():
            raise DidNotRun(f"missing {p}")
    try:
        template = Path(a.template).read_text()
    except OSError as exc:
        raise DidNotRun(f"cannot read the OVF template: {exc}") from exc
    ovf = render_ovf(
        template,
        a.version,
        a.system_size,
        a.data_size,
        vmdks[0].stat().st_size,
        vmdks[1].stat().st_size,
    ).encode()
    mf = "".join(
        f"SHA256({n})= {h}\n"
        for n, h in (
            (ovf_name, hashlib.sha256(ovf).hexdigest()),
            (sys_name, sha256_file(vmdks[0])),
            (data_name, sha256_file(vmdks[1])),
        )
    ).encode()
    tmp = ova.with_name(f".{ova.name}.tmp")
    with tarfile.open(tmp, "w", format=tarfile.USTAR_FORMAT) as tar:
        tar.addfile(_tarinfo(ovf_name, len(ovf)), io.BytesIO(ovf))
        tar.addfile(_tarinfo(mf_name, len(mf)), io.BytesIO(mf))
        for p in vmdks:
            with p.open("rb") as f:
                tar.addfile(_tarinfo(p.name, p.stat().st_size), f)
    os.replace(tmp, ova)
    print(f"wrote {ova}")
    return 0


# --- manifest ---


def _release_version(outdir: Path) -> str:
    """The one version whose OVA sits in outdir."""
    found = sorted(p.name for p in outdir.glob("autohotfix-*.ova"))
    if len(found) != 1:
        raise DidNotRun(f"expected exactly one autohotfix-<version>.ova in {outdir}, found {found}")
    v = found[0][len("autohotfix-") : -len(".ova")]
    if not VERSION_RE.fullmatch(v):
        raise DidNotRun(f"{found[0]}: version {v!r} is not MAJOR.MINOR.PATCH")
    return v


def _installed(root: Path) -> dict[str, dict]:
    """name -> {version, checksum, has_files} from the image's apk database."""
    db = root / "lib" / "apk" / "db" / "installed"
    try:
        text = db.read_text()
    except OSError as exc:
        raise DidNotRun(f"cannot read the image's apk database: {exc}") from exc
    out: dict[str, dict] = {}
    for block in text.split("\n\n"):
        lines = block.splitlines()
        fields = dict(ln.split(":", 1) for ln in lines if len(ln) > 2 and ln[1] == ":")
        if "P" in fields and "V" in fields:
            name = fields["P"]
            if not fields.get("C"):
                raise DidNotRun(f"{db}: package {name} has no C: checksum line")
            out[name] = {
                "version": fields["V"],
                "checksum": fields["C"],
                "has_files": any(ln.startswith("R:") for ln in lines),
                "license": fields.get("L") or None,
            }
    if not out:
        raise DidNotRun(f"{db} lists no packages")
    return out


def _pins(packages: Path) -> list[tuple[str, str | None]]:
    try:
        text = packages.read_text()
    except OSError as exc:
        raise DidNotRun(f"cannot read {packages}: {exc}") from exc
    out = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        name, _, ver = ln.partition("=")
        out.append((name.strip(), ver.strip() or None))
    return out


def _apk_sha256(cache: Path, name: str, version: str, has_files: bool) -> str | None:
    # apk's cache names a file <name>-<version>.<8 hex>.apk
    rx = re.compile(re.escape(f"{name}-{version}") + r"(\.[0-9a-f]{8})?\.apk")
    hits = sorted(p for p in cache.iterdir() if rx.fullmatch(p.name))
    if not hits and not has_files:
        return None  # apk v3 caches no metapackage (R26)
    if not hits:
        raise DidNotRun(f"no .apk in the cache for {name}-{version}")
    sums = {sha256_file(p) for p in hits}
    if len(sums) != 1:
        raise Refused(f"the cache holds different .apk files for {name}-{version}")
    return sums.pop()


def dist_info_name(version: str) -> str:
    """The one generated file under /opt/autohotfix (R32): importlib.metadata reads the version
    from it, so the console and the board show the release's version."""
    return f"autohotfix-{_version(version)}.dist-info/METADATA"


def dist_info_metadata(version: str) -> bytes:
    """Exactly what image/setup.sh writes into dist_info_name(version)."""
    return f"Metadata-Version: 2.1\nName: autohotfix\nVersion: {_version(version)}\n".encode()


def _files(base: Path) -> list[Path]:
    return sorted(p for p in base.rglob("*") if p.is_file() and not p.is_symlink())


def _added_files(root: Path, overlay: Path, app: Path, version: str) -> list[dict[str, str]]:
    added: dict[str, str] = {}
    for src in _files(overlay):
        rel = src.relative_to(overlay).as_posix()
        if rel in FRAGMENTS:
            target = root / FRAGMENTS[rel]
            frag = [
                ln for ln in src.read_text().splitlines() if ln.strip() and not ln.startswith("#")
            ]
            have = target.read_text().splitlines() if target.is_file() else []
            if not all(ln in have for ln in frag):
                raise Refused(f"/{FRAGMENTS[rel]} in the image lacks the lines of {rel}")
            continue
        img = root / rel
        if not img.is_file() or img.is_symlink() or img.read_bytes() != src.read_bytes():
            raise Refused(f"/{rel} in the image differs from the overlay")
        added[f"/{rel}"] = sha256_file(img)

    img_app = root / APP_DIR
    if not img_app.is_dir():
        raise Refused(f"/{APP_DIR} is missing from the image")
    license_src = app.parent / "LICENSE"
    want: dict[str, bytes] = {"LICENSE": license_src.read_bytes()}
    for src in _files(app):
        if "__pycache__" in src.relative_to(app).parts:
            continue
        want[f"{app.name}/{src.relative_to(app).as_posix()}"] = src.read_bytes()
    # the generated dist-info (R32): required, and only with exactly the expected three lines
    want[dist_info_name(version)] = dist_info_metadata(version)
    for rel, data in want.items():
        img = img_app / rel
        if not img.is_file() or img.is_symlink() or img.read_bytes() != data:
            raise Refused(f"/{APP_DIR}/{rel} in the image differs from the source")
    for img in sorted(img_app.rglob("*")):
        rel = img.relative_to(img_app)
        if img.is_symlink() or (not img.is_file() and not img.is_dir()):
            raise Refused(f"/{APP_DIR}/{rel.as_posix()} is not a regular file")
        if not img.is_file():
            continue
        if rel.as_posix() not in want and not ("__pycache__" in rel.parts and img.suffix == ".pyc"):
            raise Refused(f"/{APP_DIR}/{rel.as_posix()} in the image is not in the source")
        added[f"/{APP_DIR}/{rel.as_posix()}"] = sha256_file(img)  # R24: .pyc included

    wrapper = root / WRAPPER
    if not wrapper.is_file():
        raise Refused(f"/{WRAPPER} is missing from the image")
    added[f"/{WRAPPER}"] = sha256_file(wrapper)
    return [{"path": p, "sha256": h} for p, h in sorted(added.items())]


def build_manifest(a: argparse.Namespace) -> dict:
    outdir, root, cache = Path(a.outdir), Path(a.image_root), Path(a.apk_cache)
    overlay, app = Path(a.overlay), Path(a.app)
    for p in (outdir, root, cache, overlay, app):
        if not p.is_dir():
            raise DidNotRun(f"not a directory: {p}")
    if not re.fullmatch(r"v[0-9]+\.[0-9]+|edge", a.alpine_branch):
        raise DidNotRun(f"alpine branch {a.alpine_branch!r} is not vN.N")
    version = _release_version(outdir)
    installed = _installed(root)
    for name, ver in _pins(Path(a.packages)):
        if name not in installed:
            raise Refused(f"package {name} from packages.txt is not installed in the image")
        if ver is not None and installed[name]["version"] != ver:
            raise Refused(
                f"pin mismatch {name}: packages.txt {ver}, image {installed[name]['version']}"
            )
    packages = [
        {
            "name": n,
            "version": i["version"],
            "apk_checksum": i["checksum"],
            "apk_sha256": _apk_sha256(cache, n, i["version"], i["has_files"]),
        }
        for n, i in sorted(installed.items())
    ]
    release_files = []
    for name in sorted(release_names(version)):
        p = outdir / name
        if not p.is_file():
            raise DidNotRun(f"missing release file {p}")
        release_files.append({"name": name, "sha256": sha256_file(p), "size": p.stat().st_size})
    return {
        "version": version,
        "alpine_branch": a.alpine_branch,
        "packages": packages,
        "added_files": _added_files(root, overlay, app, version),
        "release_files": release_files,
    }


def _source_urls(branch: str) -> tuple[str, str]:
    """The Alpine aports tree and the distfiles mirror for the branch the image was built from."""
    if branch == "edge":
        return (
            "https://gitlab.alpinelinux.org/alpine/aports/-/tree/master",
            "https://distfiles.alpinelinux.org/distfiles/edge/",
        )
    return (
        f"https://gitlab.alpinelinux.org/alpine/aports/-/tree/{branch[1:]}-stable",
        f"https://distfiles.alpinelinux.org/distfiles/{branch}/",
    )


def third_party_text(version: str, branch: str, installed: dict[str, dict]) -> bytes:
    """THIRD-PARTY.txt (p27 G5 I, launch review r8): every package of the image, its version and
    the license its apk records (the `L:` line), with where the sources are. Deterministic."""
    aports, distfiles = _source_urls(branch)
    rows = [
        f"  {n} {i['version']} {i.get('license') or '(no license recorded)'}"
        for n, i in sorted(installed.items())
    ]
    text = [
        f"autohotfix {version}: third-party software in the appliance image",
        "",
        "autohotfix itself is AGPL-3.0-only (LICENSE in /opt/autohotfix and in its source).",
        f"The image is Alpine Linux {branch}. Each package below is the Alpine build of the named",
        "version, under the license its package records (package version license):",
        "",
        *rows,
        "",
        "The build recipes and patches of every package are in Alpine's aports tree:",
        f"  {aports}",
        "The upstream source archives Alpine built from are mirrored at:",
        f"  {distfiles}",
        "",
    ]
    return "\n".join(text).encode()


def dump_manifest(m: dict) -> bytes:
    return (json.dumps(m, sort_keys=True, indent=2) + "\n").encode()


def cmd_manifest(a: argparse.Namespace) -> int:
    m = build_manifest(a)
    installed = _installed(Path(a.image_root))
    notice = third_party_text(m["version"], m["alpine_branch"], installed)
    _write_atomic(Path(a.outdir) / THIRD_PARTY, notice)
    _write_atomic(Path(a.outdir) / MANIFEST, dump_manifest(m))
    print(f"wrote {Path(a.outdir) / THIRD_PARTY}")
    print(f"wrote {Path(a.outdir) / MANIFEST}")
    return 0


# --- sums ---


def _denylist() -> list[str]:
    """The same rule as the git hooks: $AUTOHOTFIX_DENYLIST, else autohotfix-private/denylist.txt
    beside the repo; required unless AUTOHOTFIX_LEAK_NO_DENYLIST=1."""
    if os.environ.get("AUTOHOTFIX_LEAK_NO_DENYLIST") == "1":
        print(
            "release: WARNING: denylist check skipped (AUTOHOTFIX_LEAK_NO_DENYLIST=1)",
            file=sys.stderr,
        )
        return []
    path = Path(
        os.environ.get("AUTOHOTFIX_DENYLIST") or REPO.parent / "autohotfix-private" / "denylist.txt"
    )
    try:
        return leak_gate.load_denylist(path)
    except leak_gate.DidNotRun as exc:
        raise DidNotRun(f"leak gate: {exc}") from exc


def _load_manifest(path: Path) -> dict:
    try:
        m = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise DidNotRun(f"cannot read {path}: {exc}") from exc
    if not isinstance(m, dict):
        raise DidNotRun(f"{path} is not a manifest")
    return m


def _print_hits(hits: list[leak_gate.Hit]) -> None:
    for h in hits:
        print(f"leak: {h.path}:{h.line}: {h.reason}")


def cmd_scan_disk(a: argparse.Namespace) -> int:
    try:
        hits = disk_scan.scan_image(Path(a.image), "qcow2", _denylist())
    except leak_gate.DidNotRun as exc:
        raise DidNotRun(f"raw-disk scan: {exc}") from exc
    if hits:
        _print_hits(hits)
        raise Refused(f"{len(hits)} raw-disk hit(s) in {Path(a.image).name}")
    print(f"raw-disk scan clean: {Path(a.image).name}")
    return 0


def cmd_sums(a: argparse.Namespace) -> int:
    outdir = Path(a.outdir)
    if (outdir / SIG).exists():
        raise DidNotRun(f"{outdir / SIG} exists; remove it before writing new sums")
    m = _load_manifest(outdir / MANIFEST)
    version = m.get("version")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise DidNotRun("manifest.json has no valid version")
    names = sorted([*release_names(version), MANIFEST, THIRD_PARTY])
    for n in names:
        if not (outdir / n).is_file():
            raise DidNotRun(f"missing {outdir / n}")

    deny = _denylist()
    hits = leak_gate.scan([outdir / MANIFEST, outdir / THIRD_PARTY], deny, names=False)
    ova = outdir / f"autohotfix-{version}.ova"
    ovf_name = ova_members(version)[0]
    try:
        with tarfile.open(ova) as tar:
            first = tar.next()
            if first is None or first.name != ovf_name:
                raise Refused(f"{ova.name}: the first member is not {ovf_name}")
            f = tar.extractfile(first)
            if f is None:
                raise Refused(f"{ova.name}: {ovf_name} is not a regular file")
            ovf_text = f.read().decode("utf-8", "replace")
    except (OSError, tarfile.TarError) as exc:
        raise DidNotRun(f"cannot read {ova}: {exc}") from exc
    hits += leak_gate.scan_text(ovf_text, deny, f"{ova.name}:{ovf_name}")
    try:
        for n in release_names(version):
            if n.endswith(".qcow2"):
                hits += disk_scan.scan_image(outdir / n, "qcow2", deny)
        disks = [n for n in ova_members(version) if n.endswith(".vmdk")]
        hits += disk_scan.scan_ova(ova, disks, deny)
    except leak_gate.DidNotRun as exc:
        raise DidNotRun(f"raw-disk scan: {exc}") from exc
    if hits:
        _print_hits(hits)
        raise Refused(f"{len(hits)} leak gate hit(s); SHA256SUMS not written")

    sums = {n: sha256_file(outdir / n) for n in names}
    listed = {r.get("name"): r.get("sha256") for r in m.get("release_files", [])}
    for n in release_names(version):
        if listed.get(n) != sums[n]:
            raise Refused(f"{n} does not match manifest.json")
    _write_atomic(outdir / SUMS, "".join(f"{sums[n]}  {n}\n" for n in names).encode())
    print(f"wrote {outdir / SUMS}")
    return 0


# --- sign / verify ---


def _ssh_keygen() -> None:
    if shutil.which("ssh-keygen") is None:
        raise DidNotRun("ssh-keygen is not installed")


def cmd_sign(a: argparse.Namespace) -> int:
    outdir = Path(a.outdir)
    if not (outdir / SUMS).is_file():
        raise DidNotRun(f"missing {outdir / SUMS}")
    if (outdir / SIG).exists():
        raise DidNotRun(f"{outdir / SIG} already exists")
    _ssh_keygen()
    argv = ["ssh-keygen", "-Y", "sign", "-n", NAMESPACE, "-f", str(Path(a.key).resolve()), SUMS]
    r = subprocess.run(argv, cwd=outdir, check=False)
    if r.returncode != 0:
        raise Refused(f"ssh-keygen -Y sign failed (exit {r.returncode})")
    print(f"wrote {outdir / SIG}")
    return 0


_SUM_LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)")


def cmd_verify(a: argparse.Namespace) -> int:
    outdir, signers = Path(a.outdir), Path(a.allowed_signers)
    for p in (outdir / SUMS, outdir / SIG, signers):
        if not p.is_file():
            raise DidNotRun(f"missing {p}")
    _ssh_keygen()
    argv = ["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", PRINCIPAL, "-n", NAMESPACE]
    argv += ["-s", str(outdir / SIG)]
    with (outdir / SUMS).open("rb") as stdin:
        r = subprocess.run(argv, stdin=stdin, check=False, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"BAD signature: {SIG} ({(r.stderr or r.stdout).strip().splitlines()[-1:]})")
        return 1
    bad = []
    rows = (outdir / SUMS).read_text().splitlines()
    if not rows:
        bad.append(f"{SUMS} is empty")
    for row in rows:
        m = _SUM_LINE.fullmatch(row)
        if not m:
            bad.append(f"malformed line in {SUMS}: {row!r}")
            continue
        p = outdir / m.group(2)
        if not p.is_file():
            bad.append(f"{m.group(2)}: missing")
        elif sha256_file(p) != m.group(1):
            bad.append(f"{m.group(2)}: sha256 mismatch")
    for b in bad:
        print(f"FAILED {b}")
    if bad:
        return 1
    print(f"OK signature ({PRINCIPAL}) and {len(rows)} file(s)")
    return 0


# --- compare ---


def _entries(m: dict, key: str) -> set[str]:
    val = m.get(key)
    if not isinstance(val, list):
        raise DidNotRun(f"manifest has no {key} list")
    return {json.dumps(e, sort_keys=True) for e in val}


def cmd_compare(a: argparse.Namespace) -> int:
    ma, mb = _load_manifest(Path(a.a)), _load_manifest(Path(a.b))
    diff = 0
    for key in ("packages", "added_files"):
        ea, eb = _entries(ma, key), _entries(mb, key)
        for e in sorted(ea - eb):
            print(f"- {key}: {e}")
            diff += 1
        for e in sorted(eb - ea):
            print(f"+ {key}: {e}")
            diff += 1
    if diff:
        print(f"{diff} differing entr{'y' if diff == 1 else 'ies'}")
        return 1
    print("same packages and added files")
    return 0


# --- CLI ---


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="release", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("ova")
    p.add_argument("dir")
    p.add_argument("--version", required=True)
    p.add_argument("--template", required=True)
    p.add_argument("--system-size", type=int, required=True)
    p.add_argument("--data-size", type=int, required=True)
    p.set_defaults(fn=cmd_ova)
    p = sub.add_parser("manifest")
    p.add_argument("outdir")
    for opt in ("--alpine-branch", "--packages", "--overlay", "--app", "--image-root"):
        p.add_argument(opt, required=True)
    p.add_argument("--apk-cache", required=True)
    p.set_defaults(fn=cmd_manifest)
    p = sub.add_parser("sums")
    p.add_argument("outdir")
    p.set_defaults(fn=cmd_sums)
    p = sub.add_parser("scan-disk")
    p.add_argument("image")
    p.set_defaults(fn=cmd_scan_disk)
    p = sub.add_parser("sign")
    p.add_argument("outdir")
    p.add_argument("--key", required=True)
    p.set_defaults(fn=cmd_sign)
    p = sub.add_parser("verify")
    p.add_argument("outdir")
    p.add_argument("--allowed-signers", required=True)
    p.set_defaults(fn=cmd_verify)
    p = sub.add_parser("compare")
    p.add_argument("a")
    p.add_argument("b")
    p.set_defaults(fn=cmd_compare)
    return ap


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    try:
        if getattr(args, "version", None) is not None:
            _version(args.version)
        return args.fn(args)
    except Refused as exc:
        print(f"release: refused: {exc}", file=sys.stderr)
        return 1
    except (DidNotRun, ValueError) as exc:
        print(f"release: did not run: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - a crash must read as did-not-run, never as ok
        print(f"release: did not run: unexpected {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
