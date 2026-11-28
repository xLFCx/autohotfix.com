# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Onboarding on the lab guests, through the CLI entry points (decisions 0052-0055).

- `test_onboard_lab` (``CT_VARS``): `discover` scans exactly the two lab addresses as /32s;
  both answer SSH with a debian-13 guess (after `init` made the state DB). `import` logs in to the container as
  ``AHF_LAB_IMPORT_USER`` with the password from ``AHF_LAB_IMPORT_PASSWORD_FILE`` (read by
  the CLI from stdin; this process never reads it) into a fresh config: v1 holds the host
  (sudo, not approved) and the user's authorized_keys holds exactly one
  ``from="…",restrict`` line. The Proxmox connection is then added by hand as v2, as an
  operator would (proposals cannot add `hypervisors`). `inventory` proposes the pip and npm
  trees, exampleapp.service (pickup restart, port 8080) and the guest (vmid, lxc);
  approving every proposal gives a version the loader accepts.
- `test_onboard_import_key_login_lab` (``VM_VARS``): `import` of the lab VM as root with
  ``--login-key``; a second login with ONLY the new key works.

Cleanup always runs (`_body_then_restore`): our line is removed with the importer's own
`install.remove` (as the import user), a `.bak.*-autohotfix` backup must equal the file
before the import and is deleted, and an ``~/.ssh`` the import created is removed again
once it holds only an empty authorized_keys. root's authorized_keys must be unchanged on
both guests. Only the two lab addresses are contacted; secrets are referenced by path only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from autohotfix.config.write import config_lock, load_live, write_version
from autohotfix.importer import LoginKey, install
from autohotfix.importer.session import LoginSession
from autohotfix.localrun import SubprocessRunner
from autohotfix.state import inventory as inventory_doc
from autohotfix.state.store import Store
from autohotfix.target.keys import key_file
from tests.lab.test_change_lab import _body_then_restore
from tests.lab.test_net_lab import CONN, PVE_VARS, checked_vmid, lab_env_set

CT_VARS = (
    *PVE_VARS,
    "AHF_LAB_HOST",
    "AHF_LAB_KEY",
    "AHF_LAB_KNOWN_HOSTS",
    "AHF_LAB_VM_HOST",
    "AHF_LAB_CT_VMID",
    "AHF_LAB_IMPORT_USER",
    "AHF_LAB_IMPORT_PASSWORD_FILE",
)
VM_VARS = ("AHF_LAB_VM_HOST", "AHF_LAB_KEY", "AHF_LAB_VM_KNOWN_HOSTS")
# The file as it was, every autohotfix backup beside it, and whether ~/.ssh exists.
STATE_SH = r"""d=$1/.ssh
if [ -d "$d" ]; then echo dir; else echo nodir; fi
for b in "$d"/authorized_keys.bak.*-autohotfix; do [ -e "$b" ] && echo "bak $b"; done
if [ -f "$d/authorized_keys" ]; then echo file; base64 -w0 "$d/authorized_keys"; echo; fi
exit 0
"""


def cli(*argv: str, stdin=None) -> tuple[int, str, str]:
    r = subprocess.run([sys.executable, "-m", "autohotfix", *argv], stdin=stdin,
                       capture_output=True, timeout=900, check=False)  # fmt: skip
    return r.returncode, r.stdout.decode(), r.stderr.decode()


def root_session(addr: str, kh: Path, key: Path) -> LoginSession:
    return LoginSession(SubprocessRunner(), addr, "root", LoginKey(key), kh)


def vm_key() -> Path:
    return Path(os.environ.get("AHF_LAB_VM_KEY") or os.environ["AHF_LAB_KEY"])


def sh(runner, argv: list[str], **kw) -> str:
    r = runner.run(argv, timeout=60.0, **kw)
    assert r.rc == 0, (argv[:2], r.rc, r.stderr[-300:])
    return r.stdout.decode("utf-8", "replace")


def digest(runner, path: str) -> str:
    return hashlib.sha256(base64.b64decode(sh(runner, ["base64", "-w0", path]))).hexdigest()


def root_ak(runner) -> str:
    """root's authorized_keys digest; root's home comes from getent, never a literal."""
    return digest(runner, home_of(runner, "root") + "/.ssh/authorized_keys")


def home_of(runner, user: str) -> str:
    return sh(runner, ["getent", "passwd", user]).strip().split(":")[5]


def ak_state(runner, home: str) -> dict:
    out = sh(runner, ["sh", "-c", STATE_SH, "--", home]).splitlines()
    st = {"dir": out[0] == "dir", "baks": sorted(x[4:] for x in out if x.startswith("bak ")),
          "file": None}  # fmt: skip
    if "file" in out:
        st["file"] = base64.b64decode(out[out.index("file") + 1])
    return st


def ed25519_fp(known_hosts: Path, addr: str) -> str:
    for ln in known_hosts.read_text().splitlines():
        f = ln.split()
        if len(f) >= 3 and f[0] == addr and f[1] == "ssh-ed25519":
            raw = hashlib.sha256(base64.b64decode(f[2])).digest()
            return "SHA256:" + base64.b64encode(raw).decode().rstrip("=")
    pytest.fail(f"no ssh-ed25519 key for {addr} in {known_hosts}")


class _AsUser:
    """The importer's remove runs AS the login user: root's session, switched to it."""

    def __init__(self, runner, user: str) -> None:
        self._r, self.user = runner, user

    def run(self, argv, **kw):
        return self._r.run(argv, as_user=self.user, **kw)


def discover(state: Path, cfg: Path, *addrs: str) -> dict[str, dict]:
    if not state.exists():  # a new appliance's state DB (final review C1), paired (0059)
        rc, out, err = cli(
            "init", "--state", str(state), "--config-dir", str(cfg), "--by", "lab-test"
        )
        assert rc == 0, (rc, err)
    cidrs = [x for a in addrs for x in ("--cidr", f"{a}/32")]
    rc, out, err = cli("discover", "--state", str(state), *cidrs, "--json")
    assert rc == 0, (rc, err)
    return {r["addr"]: r for r in json.loads(out)}


def imported(out: str) -> str:
    words = out.split()
    assert len(words) == 4 and words[2:] == ["imported", "(v1)"], out
    return words[0]


def restore_ak(runner, user: str, home: str, before: dict, observed: dict) -> list[str]:
    """Remove our lines (install.remove), check and delete new backups, drop a created ~/.ssh."""
    errors: list[str] = []
    try:
        now = ak_state(runner, home)
        old = set((before["file"] or b"").decode().splitlines())
        ours = [ln for ln in (now["file"] or b"").decode().splitlines()
                if ln not in old and install._LINE_RE.fullmatch(ln)]  # fmt: skip
        target = runner if user == "root" else _AsUser(runner, user)
        observed["removed"] = [install.remove(target, user, ln) for ln in ours]
        after = ak_state(runner, home)
        observed["file after remove"] = (
            "absent" if after["file"] is None else "empty" if after["file"] == b"" else
            f"{len(after['file'])} bytes")  # fmt: skip
        if after["file"] != before["file"] and not (before["file"] is None
                                                     and after["file"] == b""):  # fmt: skip
            errors.append(f"authorized_keys differs after the remove: {observed}")
        for b in sorted(set(after["baks"]) - set(before["baks"])):
            got = base64.b64decode(sh(runner, ["base64", "-w0", b]))
            observed.setdefault("backups", []).append((b, got == before["file"]))
            if got != before["file"]:
                errors.append(f"backup {b} does not equal the file before the import")
            sh(runner, ["rm", "-f", "--", b])
        if not before["dir"] and after["dir"]:
            drop = 'f=$1/.ssh/authorized_keys; if [ -f "$f" ] && [ ! -s "$f" ]; then rm -- "$f"; fi'
            sh(runner, ["sh", "-c", drop + '; rmdir -- "$1/.ssh"', "--", home])
        final = ak_state(runner, home)
        if final != before:
            errors.append(f"not back to the baseline: {final} != {before}")
    except (Exception, pytest.fail.Exception) as e:  # noqa: BLE001 - report, never lose it
        errors.append(f"restore: {type(e).__name__}: {e}")
    print("LAB-OBSERVED", json.dumps(observed, sort_keys=True, default=str))  # pass or fail
    return errors


def _by_path(props: list[dict], hid: str) -> dict[str, dict]:
    return {p["path"][len(f"hosts[{hid}].") :]: p for p in props}


@pytest.mark.skipif(not lab_env_set(CT_VARS), reason="AHF_LAB_* not set")
def test_onboard_lab(tmp_path):
    vmid = checked_vmid("AHF_LAB_CT_VMID")
    ct, vm = os.environ["AHF_LAB_HOST"], os.environ["AHF_LAB_VM_HOST"]
    kh = Path(os.environ["AHF_LAB_KNOWN_HOSTS"])
    user, pwfile = os.environ["AHF_LAB_IMPORT_USER"], os.environ["AHF_LAB_IMPORT_PASSWORD_FILE"]
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    keys, khf = tmp_path / "keys", tmp_path / "known_hosts"
    root = root_session(ct, kh, Path(os.environ["AHF_LAB_KEY"]))
    root_ak0 = root_ak(root)
    home = home_of(root, user)
    before = ak_state(root, home)
    observed: dict[str, object] = {"before": {**before, "file": before["file"] is not None}}

    def body() -> None:
        found = discover(state, cfg, ct, vm)
        observed["discover"] = found
        assert set(found) == {ct, vm}, found
        for row in found.values():
            assert (row["ssh"], row["os_guess"]) == (True, "debian-13"), row
        fp = ed25519_fp(kh, ct)
        assert fp in found[ct]["keys"], "discovery did not record the real host key"

        with open(pwfile, "rb") as pw:
            rc, out, err = cli("import", "--state", str(state), "--config-dir", str(cfg),
                               "--keys-dir", str(keys), "--known-hosts", str(khf), "--tz", "UTC",
                               "--user", user, "--host-key", f"{ct}={fp}", "--by", "lab-test",
                               "--password-stdin", ct, stdin=pw)  # fmt: skip
        observed["import"] = (rc, out.strip(), err.strip())
        assert rc == 0, (rc, err)
        hid = imported(out)
        v1 = json.loads((cfg / "v1.json").read_text())
        h = next(x for x in v1["hosts"] if x["id"] == hid)
        assert (h["addr"], h["ssh_user"], h["sudo"], h["approved"]) == (ct, user, True, False), h
        lines = (ak_state(root, home)["file"] or b"").decode().splitlines()
        assert len(lines) == 1 and lines[0].startswith('from="'), lines
        assert install._LINE_RE.fullmatch(lines[0]) and ",restrict " in lines[0], lines
        pub = key_file(keys, hid).with_name(key_file(keys, hid).name + ".pub").read_text().split()
        assert lines[0].endswith(" ".join(pub[:2]) + f" autohotfix-{hid}"), lines

        # The operator adds the Proxmox connection (proposals cannot touch `hypervisors`).
        conn = {"id": CONN, "kind": "proxmox", "url": os.environ["AHF_LAB_PVE_URL"],
                "token_id": os.environ["AHF_LAB_PVE_TOKEN_ID"],
                "tls_fingerprint": os.environ["AHF_LAB_PVE_FINGERPRINT"]}  # fmt: skip
        v2 = {**v1, "hypervisors": [conn], "version": 2, "approved_by": "lab-test",
              "approved_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}  # fmt: skip
        with config_lock(cfg):
            write_version(cfg, v2)
        assert load_live(cfg)[0] == 2

        rc, out, err = cli("inventory", "--state", str(state), "--config-dir", str(cfg),
                           "--keys-dir", str(keys), "--known-hosts", str(khf), "--secrets-dir",
                           os.environ["AHF_LAB_PVE_SECRETS_DIR"], "--json")  # fmt: skip
        observed["inventory"] = (rc, out.strip(), err.strip())
        assert rc == 0, (rc, out, err)
        (row,) = json.loads(out)
        assert (row["host"], row["outcome"]) == (hid, "passed"), row
        store = Store(state)
        try:
            observed["inventory doc"] = inventory_doc.latest(store, hid)
        finally:
            store.close()
        rc, out, err = cli("proposals", "list", "--state", str(state), "--host", hid, "--json")
        assert rc == 0, (rc, err)
        props = json.loads(out)
        observed["proposals"] = props
        by = _by_path(props, hid)
        trees = {t["path"]: t for t in by["trees"]["value"]}
        assert trees["/srv/exampleapp"]["kind"] == "pip", trees
        assert trees["/srv/examplenode"]["kind"] == "npm", trees
        units = {u["name"]: u for u in by["units"]["value"]}
        app = units["exampleapp.service"]
        assert app["pickup"] == "restart" and 8080 in app.get("ports", []), app
        hv = by["hypervisor"]["value"]
        assert (hv["kind"], hv["cluster"], hv["vmid"], hv["guest_type"]) == (
            "proxmox", CONN, vmid, "lxc"), hv  # fmt: skip

        ids = [str(p["id"]) for p in props]
        rc, out, err = cli("proposals", "approve", "--state", str(state), "--config-dir",
                           str(cfg), "--base-version", "2", "--by", "lab-test", *ids)  # fmt: skip
        assert rc == 0, (rc, err)
        n, conf = load_live(cfg)
        host = next(x for x in conf.hosts if x.id == hid)
        assert n == 3 and host.hypervisor is not None and host.hypervisor.vmid == vmid, host
        assert {t.path for t in host.trees} >= {"/srv/exampleapp", "/srv/examplenode"}
        observed["approved"] = {"version": n, "trees": [t.path for t in host.trees],
                                "units": [u.name for u in host.units]}  # fmt: skip

    _body_then_restore(body, lambda: restore_ak(root, user, home, before, observed))
    assert root_ak(root) == root_ak0, "CT root authorized_keys changed"
    if os.environ.get("AHF_LAB_VM_KNOWN_HOSTS"):
        vmroot = root_session(vm, Path(os.environ["AHF_LAB_VM_KNOWN_HOSTS"]), vm_key())
        observed["vm root ak"] = root_ak(vmroot)[:16]
    print("LAB-ROOT-AK", root_ak(root)[:16], observed.get("vm root ak"))


@pytest.mark.skipif(not lab_env_set(VM_VARS), reason="AHF_LAB_VM_* not set")
def test_onboard_import_key_login_lab(tmp_path):
    vm = os.environ["AHF_LAB_VM_HOST"]
    kh = Path(os.environ["AHF_LAB_VM_KNOWN_HOSTS"])
    login = vm_key()
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    keys, khf = tmp_path / "keys", tmp_path / "known_hosts"
    root = root_session(vm, kh, login)
    root_ak0 = root_ak(root)
    rhome = home_of(root, "root")
    before = ak_state(root, rhome)
    assert before["file"] is not None and not before["baks"], "lab VM is not at its baseline"
    observed: dict[str, object] = {}

    def body() -> None:
        found = discover(state, cfg, vm)
        fp = ed25519_fp(kh, vm)
        assert fp in found[vm]["keys"], found
        rc, out, err = cli("import", "--state", str(state), "--config-dir", str(cfg),
                           "--keys-dir", str(keys), "--known-hosts", str(khf), "--tz", "UTC",
                           "--user", "root", "--host-key", f"{vm}={fp}", "--by", "lab-test",
                           "--login-key", str(login), vm)  # fmt: skip
        observed["import"] = (rc, out.strip(), err.strip())
        assert rc == 0, (rc, err)
        hid = imported(out)
        h = json.loads((cfg / "v1.json").read_text())["hosts"][0]
        assert (h["id"], h["ssh_user"], h["sudo"], h["approved"]) == (hid, "root", False, False)
        now = ak_state(root, rhome)
        old = before["file"].decode().splitlines()
        new = now["file"].decode().splitlines()
        assert new[: len(old)] == old and len(new) == len(old) + 1, "not exactly one line added"
        assert install._LINE_RE.fullmatch(new[-1]) and new[-1].endswith(f"autohotfix-{hid}")
        observed["backups after import"] = now["baks"]
        # A second login with ONLY the new key (no agent, IdentitiesOnly) runs as root.
        with LoginSession(SubprocessRunner(), vm, "root", LoginKey(key_file(keys, hid)),
                          khf) as s:  # fmt: skip
            assert sh(s, ["id", "-u"]).strip() == "0"
        observed["new key login"] = "uid 0"

    _body_then_restore(body, lambda: restore_ak(root, "root", rhome, before, observed))
    assert root_ak(root) == root_ak0, "VM root authorized_keys changed"
    print("LAB-ROOT-AK", root_ak(root)[:16])
