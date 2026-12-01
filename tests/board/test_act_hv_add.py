# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/hv_add` (decision 0074 r4, r5, r7, r8, r9, r12): the pinned token check, the
0600 token file, the `hypervisors[<id>]` proposal and one ledger row; the secret reaches no
place but the token file."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import threading
from pathlib import Path

import pytest

from autohotfix import _actions_proposals
from autohotfix.board import _act_hv, _act_import, _import_body
from autohotfix.board import app as board_app
from autohotfix.config.write import load_live
from autohotfix.hypervisor import factory
from autohotfix.hypervisor.proxmox import ProxmoxBackend
from autohotfix.hypervisor.proxmox_api import pve_path
from autohotfix.state.store import Store
from tests.board.test_act_import import BW
from tests.test_cli_import import world  # noqa: F401  # fixture

SENTINEL = "SECRET-SENTINEL-7f3a"
URL = "https://192.0.2.10:8006"
HOSTPART = "192.0.2.10"
DER = b"der-bytes-of-the-pve-certificate"
FP = hashlib.sha256(DER).digest()
FP_COLON = ":".join(f"{b:02X}" for b in FP)
TOKEN_ID = "autohotfix@pve!board"
STORAGES = {
    "pve1": [
        {"storage": "local", "type": "dir", "content": "iso,backup", "active": 1},
        {"storage": "local-zfs", "type": "zfspool", "content": "images,rootdir", "active": 1},
    ],
    "pve2": [
        {"storage": "local", "type": "dir", "content": "iso,backup", "active": 1},
        {"storage": "nas", "type": "pbs", "content": "backup", "active": 1},
        {"storage": "plain", "type": "lvm", "content": "images", "active": 1},
    ],
}
ROLES = "local (qcow2 snapshot, backup), local-zfs (snapshot), nas (backup), plain (no role)"


class Pve:
    """A fake Proxmox API behind the board's `hv_connect` (host, port, timeout) -> conn."""

    def __init__(self):
        self.der = DER
        self.connects: list[tuple] = []
        self.requests: list[tuple] = []
        self.auth: list[str] = []
        self.status: dict[str, int] = {}
        self.exc: BaseException | None = None
        self.storages = STORAGES
        self.on_nodes = None  # a hook run inside the /nodes handler (a race during the probe)

    def __call__(self, host, port, timeout):
        self.connects.append((host, port, timeout))
        if self.exc is not None:
            raise self.exc
        return _Conn(self)


class _Conn:
    def __init__(self, srv: Pve):
        self.srv = srv

    def peer_der(self):
        return self.srv.der

    def close(self):
        pass

    def request(self, method, path, headers, body):
        s = self.srv
        h = dict(headers)
        s.auth.append(h.pop("Authorization", ""))
        s.requests.append((method, path, h, body))
        root = "/api2/json/"
        tail = path[len(root) :]
        if tail in s.status:
            return s.status[tail], {}, b"{}"
        if tail == "nodes" and s.on_nodes is not None:
            s.on_nodes()
        if tail == "version":
            data: object = {"version": "8.2"}
        elif tail == "nodes":
            data = [{"node": n} for n in s.storages]
        else:
            node = tail.split("/")[1]
            data = s.storages.get(node, [])
        return 200, {"content-type": "application/json"}, json.dumps({"data": data}).encode()


class Mono:
    def __init__(self, *values):
        self.values = list(values) or [0.0]

    def __call__(self):
        return self.values.pop(0) if len(self.values) > 1 else self.values[0]


class HW:
    """The import world's board (real config, real state, real pages) with a fake Proxmox."""

    def __init__(self, bw: BW):
        self.bw, self.ctx, self.c = bw, bw.ctx, bw.c
        self.pve = Pve()
        self.ctx.hv_connect = self.pve
        self.ctx.monotonic = Mono(0.0)
        self.tok = self.c.cookies["ahf_session"]
        self.sdir = self.ctx.secrets_dir
        self.token_file = self.sdir / "proxmox-lab.token"

    @property
    def csrf(self) -> str:
        return self.bw.csrf

    def pend(self, url=URL, fp=FP):
        self.ctx.sessions.set_pending_cert(self.tok, url, fp)

    def form(self, secret=SENTINEL, **over) -> list[tuple[str, str]]:
        f = {
            "csrf": self.csrf,
            "url": URL,
            "fp_ok": "yes",
            "fp_shown": FP_COLON,
            "fingerprint": "",
            "id": "lab",
            "token_id": TOKEN_ID,
            "secret": secret,
            "by": "alex-example",
            "reason": "add the lab cluster",
        }
        f.update(over)
        return [(k, v) for k, v in f.items() if v is not None]

    def post(self, form, path="/act/hv_add"):
        return self.c.call("POST", path, form)

    def ledger(self, kind=None):
        return self.bw.ledger(kind)

    def props(self):
        return [p for p in self.bw.proposals() if p.path.startswith("hypervisors[")]

    def said(self) -> str:
        return self.bw.said[-1]


@pytest.fixture
def hw(world, tmp_path, monkeypatch):  # noqa: F811
    return HW(BW(world, tmp_path, monkeypatch, fresh=False))


def _loc(r) -> str:
    return dict(r["headers"]).get("Location", "")


def _expected_value() -> dict:
    return {
        "id": "lab",
        "kind": "proxmox",
        "url": URL,
        "token_id": TOKEN_ID,
        "tls_fingerprint": FP_COLON,
    }


def _added_msg(pid: int, k: int = 4, roles: str = ROLES, tail: str = "") -> str:
    seen = f"{k} storages seen ({roles})" if k else "0 storages seen"
    return (
        f"hypervisor lab: token works; {seen}; proposal #{pid} added: approve it on "
        f"Proposals, then run inventory{tail}"
    )


def _no_writes(hw):
    assert not hw.token_file.exists()
    assert hw.props() == []
    assert hw.ledger("hypervisor_added") == []


# --- the happy path -------------------------------------------------------------------------


def test_add_happy_path_writes_file_and_proposal(hw):
    """decision 0074 r4, r5, r7, r9: file 0600 with exactly the secret, one proposal, one
    `hypervisor_added` row, the message, and the pending certificate cleared."""
    assert hw.post([("csrf", hw.csrf), ("url", URL)], "/act/hv_cert")["status"] == 303
    assert hw.ctx.sessions.pending_cert(hw.tok) == (URL, FP)
    r = hw.post(hw.form())
    assert r["status"] == 303 and _loc(r) == "/setup", r["body"]
    st = os.lstat(hw.token_file)
    assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
    assert hw.token_file.read_bytes() == SENTINEL.encode()
    (p,) = hw.props()
    assert p.path == "hypervisors[lab]" and p.value == _expected_value()
    assert p.evidence["via"] == "board" and p.evidence["by"] == "alex-example"
    assert p.evidence["reason"] == "add the lab cluster"
    assert len(p.evidence["storages"]) == 5
    assert p.evidence["storages"][0] == {
        "node": "pve1",
        "storage": "local",
        "type": "dir",
        "content": "iso,backup",
        "active": True,
        "snapshot": "qcow2",
        "backup": True,
    }
    (row,) = hw.ledger("hypervisor_added")
    assert row.host_id is None
    assert row.payload == {
        "id": "lab",
        "proposal": p.id,
        "storages": 4,
        "by": "alex-example",
        "reason": "add the lab cluster",
        "via": "board",
    }
    assert hw.ledger("hypervisor_add_failed") == []
    assert hw.said() == _added_msg(p.id)
    assert hw.ctx.sessions.pending_cert(hw.tok) is None
    assert [q[1] for q in hw.pve.requests] == [
        "/api2/json/version",
        "/api2/json/nodes",
        "/api2/json/nodes/pve1/storage",
        "/api2/json/nodes/pve2/storage",
    ]
    assert all(a == f"PVEAPIToken={TOKEN_ID}={SENTINEL}" for a in hw.pve.auth)
    assert not hw.ctx.import_busy.locked()


def _all_bytes(root: Path, skip: Path) -> bytes:
    out = b""
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink() and p != skip:
            out += p.read_bytes()
    return out


def test_sentinel_secret_nowhere_but_the_file(hw, capfd, monkeypatch):
    """decision 0074 r12: the secret is only in the token file and the Authorization header."""
    forms = []
    real = _act_hv.handle_add

    def spy(ctx, session, form, now):
        forms.append(form)
        return real(ctx, session, form, now)

    monkeypatch.setattr(_act_hv, "handle_add", spy)
    responses = [hw.post([("csrf", hw.csrf), ("url", URL)], "/act/hv_cert")]
    responses.append(hw.post(hw.form(secret=f"  {SENTINEL}\n")))
    responses += [hw.c.call("GET", p) for p in ("/", "/setup", "/proposals")]
    # a failing submit too: token refused
    hw.pend()
    hw.pve.status["version"] = 401
    responses.append(hw.post(hw.form(id="lab2")))
    responses.append(hw.c.call("GET", "/setup"))
    assert hw.token_file.read_bytes() == SENTINEL.encode()
    sent = SENTINEL.encode()
    for r in responses:
        assert SENTINEL not in r["body"]
        assert SENTINEL not in repr(r["headers"])
    for req in hw.pve.requests:
        assert SENTINEL not in repr(req)
    assert SENTINEL not in repr(hw.pve.connects)
    for row in hw.ledger():
        assert SENTINEL not in json.dumps(row.payload)
    for p in hw.bw.proposals():
        assert SENTINEL not in json.dumps(p.value) + json.dumps(p.evidence)
    assert all(SENTINEL not in m for m in hw.bw.said)
    err = capfd.readouterr()
    assert SENTINEL not in err.err and SENTINEL not in err.out
    assert HOSTPART not in err.err
    assert len(forms) == 2
    for f in forms:
        assert SENTINEL not in repr(f)
        assert all(not any(b) for b in f.secrets.values())
    assert sent not in _all_bytes(hw.bw.tmp, hw.token_file)


# --- validation: 400 naming the field, no connection -----------------------------------------


def test_add_url_differs_from_pending_is_400(hw):
    hw.pend()
    r = hw.post(hw.form(url="https://198.51.100.4:8006"))
    assert r["status"] == 400 and "bad request: url" in r["body"]
    assert "198.51.100.4" not in r["body"]
    assert hw.pve.connects == []
    _no_writes(hw)
    assert hw.ledger("hypervisor_add_failed") == []


def test_add_without_pending_is_400_url(hw):
    r = hw.post(hw.form())
    assert r["status"] == 400 and "bad request: url" in r["body"]
    assert hw.pve.connects == []


def test_pasted_fingerprint_differs_is_400_no_connect(hw):
    hw.pend()
    other = "ab" * 32
    r = hw.post(hw.form(fp_ok=None, fingerprint=other))
    assert r["status"] == 400 and "bad request: fingerprint" in r["body"]
    assert "differs from the certificate read: read it again" in r["body"]
    assert hw.pve.connects == []
    _no_writes(hw)


def test_fp_ok_confirms_only_the_fingerprint_shown(hw):
    """0074 r4: two reads of one URL give two certificates; a submit from the first page
    (`fp_shown` = the first fingerprint) is 400 and makes no connection."""
    assert hw.post([("csrf", hw.csrf), ("url", URL)], "/act/hv_cert")["status"] == 303
    hw.pve.der = b"a second certificate"
    assert hw.post([("csrf", hw.csrf), ("url", URL)], "/act/hv_cert")["status"] == 303
    fp2 = hashlib.sha256(b"a second certificate").digest()
    assert hw.ctx.sessions.pending_cert(hw.tok) == (URL, fp2)
    n = len(hw.pve.connects)
    r = hw.post(hw.form(fp_shown=FP_COLON))
    assert r["status"] == 400 and "bad request: fingerprint" in r["body"]
    assert "differs from the certificate read: read it again" in r["body"]
    assert len(hw.pve.connects) == n
    _no_writes(hw)
    assert hw.ledger("hypervisor_add_failed") == []


@pytest.mark.parametrize(
    "shown",
    [None, "", "zz" * 32, "ab" * 31, "ab" * 32],
)
def test_fp_ok_needs_a_matching_fp_shown(hw, shown):
    hw.pend()
    r = hw.post(hw.form(fp_shown=shown))
    assert r["status"] == 400 and "bad request: fingerprint" in r["body"]
    assert FP_DIFFERS_TEXT in r["body"]
    assert hw.pve.connects == []
    _no_writes(hw)


def test_fp_ok_with_two_fp_shown_is_400(hw):
    hw.pend()
    r = hw.post(hw.form() + [("fp_shown", FP_COLON)])
    assert r["status"] == 400 and "bad request: fingerprint" in r["body"]
    assert hw.pve.connects == []


def test_fp_shown_any_case_without_colons_is_accepted(hw):
    hw.pend()
    r = hw.post(hw.form(fp_shown=FP.hex()))
    assert r["status"] == 303, r["body"]
    assert len(hw.props()) == 1


FP_DIFFERS_TEXT = "differs from the certificate read: read it again"


def test_pasted_fingerprint_equal_any_case_without_colons_is_accepted(hw):
    hw.pend()
    r = hw.post(hw.form(fp_ok=None, fingerprint=FP.hex()))
    assert r["status"] == 303, r["body"]
    assert len(hw.props()) == 1
    hw.pend()
    r = hw.post(hw.form(fp_ok=None, fingerprint=FP_COLON.lower(), id="lab2"))
    assert r["status"] == 303 and len(hw.props()) == 2


def test_pasted_fingerprint_malformed_is_400(hw):
    hw.pend()
    r = hw.post(hw.form(fp_ok=None, fingerprint="zz" * 32))
    assert r["status"] == 400 and "bad request: fingerprint" in r["body"]
    assert hw.pve.connects == []


@pytest.mark.parametrize(
    "over",
    [
        {"fp_ok": "yes", "fingerprint": FP_COLON},  # both
        {"fp_ok": None, "fingerprint": ""},  # neither
        {"fp_ok": None, "fingerprint": None},
        {"fp_ok": "no", "fingerprint": ""},  # fp_ok must be yes
    ],
)
def test_fp_ok_and_fingerprint_both_or_neither_is_400(hw, over):
    hw.pend()
    r = hw.post(hw.form(**over))
    assert r["status"] == 400 and "bad request: fp_ok" in r["body"]
    assert hw.pve.connects == []
    _no_writes(hw)


@pytest.mark.parametrize(
    "field,value",
    [
        ("id", "-lab"),
        ("id", "a" * 65),
        ("id", ""),
        ("token_id", "autohotfix@pve"),
        ("token_id", "root@pam!x y"),
        ("secret", ""),
        ("secret", "   "),
        ("secret", "x" * 257),
        ("secret", "abc def"),
        ("secret", "abc\x7fdef"),
        ("secret", "abcé"),
        ("by", ""),
        ("by", "a\nb"),
        ("reason", ""),
        ("reason", "x\ty\n"),
    ],
)
def test_each_bad_field_400_names_field_no_connect(hw, field, value):
    hw.pend()
    r = hw.post(hw.form(**{field: value}))
    assert r["status"] == 400 and f"bad request: {field}" in r["body"], r["body"]
    if field == "secret" and value.strip():
        assert value not in r["body"]
    assert hw.pve.connects == []
    _no_writes(hw)
    assert hw.ledger("hypervisor_add_failed") == []


def test_secret_of_256_bytes_accepted(hw):
    hw.pend()
    r = hw.post(hw.form(secret="x" * 256))
    assert r["status"] == 303 and hw.token_file.read_bytes() == b"x" * 256


@pytest.mark.parametrize("missing", ["id", "token_id", "secret", "by", "reason"])
def test_missing_field_is_400(hw, missing):
    hw.pend()
    r = hw.post(hw.form(**{missing: None}))
    assert r["status"] == 400 and f"bad request: {missing}" in r["body"]
    assert hw.pve.connects == []


def test_repeated_field_is_400(hw):
    hw.pend()
    r = hw.post(hw.form() + [("id", "lab2")])
    assert r["status"] == 400 and "bad request: id" in r["body"]


def test_id_in_config_or_open_proposal_is_400(hw):
    hw.pend()
    assert hw.post(hw.form())["status"] == 303
    hw.pend()
    r = hw.post(hw.form(id="LAB"))  # the open proposal's id, any case
    assert r["status"] == 400 and "bad request: id" in r["body"]
    (p,) = hw.props()
    approve = [("csrf", hw.csrf), (f"p{p.id}", "1"), ("base_version", "1")]
    approve += [("by", "alex-example"), ("reason", "ok")]
    assert hw.post(approve, "/act/proposals_approve")["status"] == 303
    assert [c.id for c in load_live(hw.ctx.config_dir)[1].hypervisors] == ["lab"]
    n = len(hw.pve.connects)
    hw.pend()
    r = hw.post(hw.form())  # now in config
    assert r["status"] == 400 and "bad request: id" in r["body"]
    assert len(hw.pve.connects) == n


def test_secret_with_trailing_newline_accepted(hw):
    """Controller ruling (1): surrounding ASCII whitespace is stripped in place."""
    hw.pend()
    r = hw.post(hw.form(secret=f"\t {SENTINEL}\r\n"))
    assert r["status"] == 303, r["body"]
    assert hw.token_file.read_bytes() == SENTINEL.encode()
    assert hw.pve.auth[0] == f"PVEAPIToken={TOKEN_ID}={SENTINEL}"


def test_secrets_dir_not_0700_is_400_before_connect(hw):
    """decision 0074 r12."""
    hw.pend()
    os.chmod(hw.sdir, 0o750)
    try:
        r = hw.post(hw.form())
    finally:
        os.chmod(hw.sdir, 0o700)
    assert r["status"] == 400 and "bad request: secrets_dir" in r["body"]
    assert "secrets dir is not this user&#x27;s 0700 directory" in r["body"] or (
        "secrets dir is not this user's 0700 directory" in r["body"]
    )
    assert hw.pve.connects == []
    _no_writes(hw)


def test_secrets_dir_symlink_is_400(hw, tmp_path):
    hw.pend()
    real = tmp_path / "real-secrets"
    hw.sdir.rename(real)
    hw.sdir.symlink_to(real)
    try:
        r = hw.post(hw.form())
    finally:
        hw.sdir.unlink()
        real.rename(hw.sdir)
    # the board's own password is read through the link; the token write is refused
    assert r["status"] == 400 and "bad request: secrets_dir" in r["body"]
    assert hw.pve.connects == []


# --- probe failures: nothing written, one failed row ----------------------------------------


def _failed(hw, step: str) -> dict:
    (row,) = hw.ledger("hypervisor_add_failed")
    assert row.host_id is None
    p = row.payload
    assert p["id"] == "lab" and p["step"] == step and p["via"] == "board"
    assert p["by"] == "alex-example" and p["reason"] == "add the lab cluster"
    assert set(p) == {"id", "step", "why", "by", "reason", "via"}
    return p


def test_pin_mismatch_writes_failed_row_and_clears_pending(hw, capfd):
    """decision 0074 r4: the certificate changed between the steps: no request byte with the
    token, a failed row, the pending certificate dropped."""
    assert hw.post([("csrf", hw.csrf), ("url", URL)], "/act/hv_cert")["status"] == 303
    hw.pve.der = b"another certificate"
    r = hw.post(hw.form())
    assert r["status"] == 303 and _loc(r) == "/setup"
    assert hw.pve.requests == [] and hw.pve.auth == []
    _no_writes(hw)
    p = _failed(hw, "pin")
    assert p["why"] == "the certificate changed since it was read; read it again"
    assert hw.said() == "hypervisor lab: the certificate changed since it was read; read it again"
    assert hw.ctx.sessions.pending_cert(hw.tok) is None
    assert "board: hv_add failed pin" in capfd.readouterr().err


def test_token_refused_nothing_written(hw):
    hw.pend()
    hw.pve.status["version"] = 401
    r = hw.post(hw.form())
    assert r["status"] == 303
    _no_writes(hw)
    assert _failed(hw, "token")["why"] == "the token was refused"
    assert hw.said() == "hypervisor lab: the token was refused"
    assert hw.ctx.sessions.pending_cert(hw.tok) == (URL, FP)  # kept: only a pin drops it


@pytest.mark.parametrize(
    "setup,why",
    [
        (lambda s: s.status.update({"version": 500}), "proxmox API GET returned HTTP 500"),
        (lambda s: s.status.update({"nodes/pve2/storage": 502}), "proxmox API GET returned HTTP 502"),
        (lambda s: setattr(s, "exc", ConnectionRefusedError(HOSTPART)), "proxmox connection failed (ConnectionRefusedError)"),
        (lambda s: setattr(s, "exc", TimeoutError()), "proxmox connection failed (timed out)"),
    ],
)  # fmt: skip
def test_api_failure_nothing_written(hw, setup, why, capfd):
    hw.pend()
    setup(hw.pve)
    r = hw.post(hw.form())
    assert r["status"] == 303
    _no_writes(hw)
    assert _failed(hw, "api")["why"] == why
    assert hw.said() == f"hypervisor lab: cannot reach the API: {why}"
    err = capfd.readouterr().err
    assert "board: hv_add failed api" in err and HOSTPART not in err


def test_bare_hvfailed_from_a_node_name_is_api(hw):
    """Carried from Task 2: a node named '..' makes pve_path raise a bare HvFailed."""
    hw.pend()
    hw.pve.storages = {"..": []}
    r = hw.post(hw.form())
    assert r["status"] == 303
    _no_writes(hw)
    assert _failed(hw, "api")["why"] == "bad API path segment"
    assert hw.said() == "hypervisor lab: cannot reach the API: bad API path segment"


def test_unexpected_exception_in_probe_is_api_type_name(hw, monkeypatch):
    hw.pend()

    def boom(*a, **k):
        raise KeyError(SENTINEL)

    monkeypatch.setattr(_act_hv, "probe", boom)
    r = hw.post(hw.form())
    assert r["status"] == 303
    _no_writes(hw)
    assert _failed(hw, "api")["why"] == "KeyError"
    assert hw.said() == "hypervisor lab: cannot reach the API: KeyError"


DEADLINE = "stopped: the 90-second limit was reached or the board is stopping; nothing written"


def test_deadline_and_stop_nothing_written(hw):
    hw.pend()
    hw.ctx.monotonic = Mono(0.0, 10.0, 91.0)  # start, /version, then past 90 s at /nodes
    r = hw.post(hw.form())
    assert r["status"] == 303
    _no_writes(hw)
    assert _failed(hw, "deadline")["why"] == DEADLINE
    assert hw.said() == f"hypervisor lab: {DEADLINE}"
    assert [q[1] for q in hw.pve.requests] == ["/api2/json/version"]


def test_stop_event_nothing_written(hw):
    hw.pend()
    hw.ctx.import_stop.set()
    r = hw.post(hw.form())
    assert r["status"] == 303
    _no_writes(hw)
    assert _failed(hw, "deadline")["why"] == DEADLINE
    assert hw.pve.connects == []


def test_proposal_refused_removes_file(hw, monkeypatch):
    hw.pend()
    seen = []

    def refuse(*a, **k):
        seen.append(hw.token_file.read_bytes())
        return _actions_proposals.Result(2, f"no: {HOSTPART} said so")

    monkeypatch.setattr(_act_hv, "person_propose", refuse)
    r = hw.post(hw.form())
    assert r["status"] == 303
    assert seen == [SENTINEL.encode()]  # the file was written before the proposal
    _no_writes(hw)
    p = _failed(hw, "proposal")
    assert HOSTPART not in p["why"] and p["why"].startswith("no: ")
    assert hw.said().startswith("hypervisor lab: proposal refused: no: ")
    assert hw.said().endswith("; the token file was removed")
    assert HOSTPART not in hw.said()
    assert hw.ctx.sessions.pending_cert(hw.tok) == (URL, FP)


def test_proposal_raising_removes_file(hw, monkeypatch):
    hw.pend()

    def boom(*a, **k):
        raise OSError("disk")

    monkeypatch.setattr(_act_hv, "person_propose", boom)
    r = hw.post(hw.form())
    assert r["status"] == 303
    _no_writes(hw)
    assert _failed(hw, "proposal")["why"] == "OSError"
    assert hw.said() == "hypervisor lab: proposal refused: OSError; the token file was removed"
    assert not hw.ctx.import_busy.locked()


@pytest.mark.parametrize("where", ["config", "proposals"])
def test_id_recheck_raising_is_a_failed_write_row(hw, monkeypatch, where):
    """0074 r5: the id re-check right before the write cannot read the config or the open
    proposals: a `write` failed row, its own message, nothing written."""
    hw.pend()
    if where == "config":
        real, calls = _act_hv._live_or_none, []

        def live(d):
            calls.append(d)
            if len(calls) > 1:  # the first is the check before the probe
                raise PermissionError("config")
            return real(d)

        monkeypatch.setattr(_act_hv, "_live_or_none", live)
    else:
        real = Store.open_proposals

        def nodes_hook():
            def boom(self):  # once: the re-check; the test's own reads below are real
                monkeypatch.setattr(Store, "open_proposals", real)
                raise PermissionError("proposals")

            monkeypatch.setattr(Store, "open_proposals", boom)

        hw.pve.on_nodes = nodes_hook
    r = hw.post(hw.form())
    assert r["status"] == 303
    _no_writes(hw)
    assert _failed(hw, "write")["why"] == "PermissionError"
    assert hw.said() == (
        "hypervisor lab: cannot tell whether the id is free: PermissionError; nothing written"
    )
    assert not hw.ctx.import_busy.locked()


def test_added_row_failing_keeps_the_generic_cannot_tell(hw, monkeypatch):
    """What `_run` cannot attribute (the ADDED ledger append) is the generic text."""
    hw.pend()
    real = Store.ledger_append

    def append(self, kind, host, payload):
        if kind == "hypervisor_added":
            raise OSError("disk")
        return real(self, kind, host, payload)

    monkeypatch.setattr(Store, "ledger_append", append)
    r = hw.post(hw.form())
    assert r["status"] == 303
    assert hw.said().startswith("hypervisor lab: cannot tell: ")
    assert hw.said().endswith("see Setup and Proposals for what was written")


def test_write_failure_is_step_write(hw, monkeypatch):
    hw.pend()
    hw.token_file.mkdir()  # not a regular file: write_token refuses
    try:
        r = hw.post(hw.form())
    finally:
        hw.token_file.rmdir()
    assert r["status"] == 303
    assert hw.props() == []
    p = _failed(hw, "write")
    assert p["why"] == "token file path is not a regular file"
    assert hw.said() == (
        "hypervisor lab: cannot write the token file: token file path is not a regular file"
    )


def test_symlink_at_token_path_is_refused(hw, tmp_path):
    hw.pend()
    target = tmp_path / "elsewhere"
    target.write_bytes(b"x")
    hw.token_file.symlink_to(target)
    r = hw.post(hw.form())
    assert r["status"] == 303
    assert target.read_bytes() == b"x" and hw.token_file.is_symlink()
    assert _failed(hw, "write")["why"] == "token file path is not a regular file"
    assert hw.props() == []


def test_leftover_token_file_is_replaced(hw):
    hw.pend()
    hw.token_file.write_bytes(b"old-leftover-of-a-rejected-proposal\n")
    os.chmod(hw.token_file, 0o644)
    r = hw.post(hw.form())
    assert r["status"] == 303
    assert hw.token_file.read_bytes() == SENTINEL.encode()
    assert stat.S_IMODE(os.lstat(hw.token_file).st_mode) == 0o600
    assert len(hw.props()) == 1


def test_zero_storages_still_added_with_hint(hw):
    hw.pend()
    hw.pve.storages = {"pve1": []}
    r = hw.post(hw.form())
    assert r["status"] == 303
    (p,) = hw.props()
    assert p.evidence["storages"] == []
    assert hw.said() == _added_msg(
        p.id, k=0, tail="; the token sees no storages: check Datastore.Audit"
    )
    assert hw.ledger("hypervisor_added")[0].payload["storages"] == 0


def test_seventeen_nodes_lists_sixteen_with_suffix(hw):
    hw.pend()
    hw.pve.storages = {
        f"n{i:02d}": [{"storage": "local", "type": "dir", "content": "", "active": 1}]
        for i in range(17)
    }
    r = hw.post(hw.form())
    assert r["status"] == 303
    storage_calls = [q for q in hw.pve.requests if q[1].endswith("/storage")]
    assert len(storage_calls) == 16 and not any("n16" in q[1] for q in storage_calls)
    (p,) = hw.props()
    assert len(p.evidence["storages"]) == 16
    assert hw.said() == _added_msg(
        p.id, k=1, roles="local (qcow2 snapshot)", tail="; first 16 nodes listed"
    )


def test_hv_add_busy_during_import(hw):
    """decision 0074 r8: the import lock is shared; busy is 303 + BUSY, body unread."""
    hw.pend()

    class NoRead(io.BytesIO):
        def read(self, *a):
            pytest.fail("the body was read")

        readinto = readline = read

    with hw.ctx.import_busy:
        environ_input = NoRead()
        r = hw.c.call("POST", "/act/hv_add", hw.form(), headers={"wsgi.input": environ_input})
    assert r["status"] == 303 and _loc(r) == "/setup"
    assert hw.bw.said[-1] == _act_import.BUSY
    assert hw.pve.connects == []
    _no_writes(hw)


def test_hv_add_csrf_required(hw):
    hw.pend()
    r = hw.post(hw.form(csrf="wrong"))
    assert r["status"] == 403 and hw.pve.connects == []
    assert not hw.ctx.import_busy.locked()


def test_hv_add_body_over_limit_is_413(hw):
    hw.pend()
    assert _act_hv.HV_MAX_BODY == 4096
    r = hw.post(hw.form(reason="x" * 4100))
    assert r["status"] == 413 and hw.pve.connects == []
    assert not hw.ctx.import_busy.locked()


@pytest.mark.parametrize(
    "url,name",
    [
        ("https://192.0.2.77:8006", "192.0.2.77"),  # named after the connection's own address
        (URL, "198.51.100.9"),  # named after a configured host's address (OTHER_ADDR)
    ],
)
def test_storage_named_like_an_address_is_redacted_on_home(hw, url, name):
    """0068 r7 via 0074 r7: the message passes the request's free-text redactor (the config's
    and the open proposals' addresses, and this connection's URL host), and the home page's."""
    hw.pend(url=url)
    hw.pve.storages = {"pve1": [{"storage": name, "type": "nfs", "content": "backup"}]}
    assert hw.post(hw.form(url=url))["status"] == 303
    assert name not in hw.said()
    home = hw.c.call("GET", "/")
    assert home["status"] == 200 and "hypervisor lab: token works" in home["body"]
    assert name not in home["body"]


def test_log_lines(hw, capfd):
    hw.pend()
    hw.post(hw.form())
    hw.pend()
    hw.post(hw.form(id="-bad"))
    err = capfd.readouterr().err
    assert "board: hv_add added\n" in err and "board: hv_add bad request\n" in err
    assert HOSTPART not in err and SENTINEL not in err


def test_session_touched_after_add(hw):
    hw.pend()
    touched = []
    real = hw.ctx.sessions.touch
    hw.ctx.sessions.touch = lambda t: (touched.append(t), real(t))
    hw.post(hw.form())
    assert touched == [hw.tok]


def test_approved_board_proposal_loads_and_backend_reads_secret(hw):
    """decision 0074 r5, r12: the approved value loads through the validated loader and the
    engine's `backend_for` reads the board's token file."""
    hw.pend()
    assert hw.post(hw.form())["status"] == 303
    (p,) = hw.props()
    approve = [("csrf", hw.csrf), (f"p{p.id}", "1"), ("base_version", "1")]
    approve += [("by", "alex-example"), ("reason", "ok")]
    r = hw.post(approve, "/act/proposals_approve")
    assert r["status"] == 303
    n, cfg = load_live(hw.ctx.config_dir)
    assert n == 2
    (conn,) = cfg.hypervisors
    assert (conn.id, conn.url, conn.token_id, conn.tls_fingerprint) == ("lab", URL, TOKEN_ID, FP)
    backend = factory.backend_for(conn, hw.sdir, hw.bw.w.kh)
    assert isinstance(backend, ProxmoxBackend)
    backend._api._https._connect = hw.pve  # read through the fake: the header it sends
    hw.pve.auth.clear()
    backend._api.get(pve_path("version"))
    assert hw.pve.auth == [f"PVEAPIToken={TOKEN_ID}={SENTINEL}"]


def test_store_not_openable_is_cannot_tell_no_connect(hw, monkeypatch):
    hw.pend()

    def boom(p):
        raise OSError("nope")

    hw.ctx.open_store = boom
    r = hw.post(hw.form())
    assert r["status"] == 303
    assert hw.said().startswith("hypervisor lab: cannot tell: ")
    assert hw.pve.connects == []
    _no_writes(hw)


def test_lock_released_and_form_wiped(hw, monkeypatch):
    forms = []
    real = _import_body.read

    def spy(*a, **k):
        f = real(*a, **k)
        forms.append(f)
        return f

    monkeypatch.setattr(board_app._import_body, "read", spy)
    hw.pend()
    hw.post(hw.form())
    assert not hw.ctx.import_busy.locked()
    assert forms and all(not any(b) for b in forms[-1].secrets.values())


def test_monotonic_defaults_to_time_monotonic(tmp_path):
    import time

    ctx = board_app.BoardCtx(tmp_path, tmp_path / "s", tmp_path, lambda: None, None)
    assert ctx.monotonic is time.monotonic
    assert isinstance(ctx.import_stop, threading.Event)


# --- fix round 1: the id taken during the probe; the pending certificate; the minors --------

OPERATOR_TOKEN = b"operator-hand-placed-token"
OPERATOR_VALUE = {
    "id": "lab",
    "kind": "proxmox",
    "url": "https://198.51.100.20:8006",
    "token_id": "ops@pve!cli",
    "tls_fingerprint": "cd" * 32,
}
TAKEN = "the id was taken while the token was checked"


def _cli_proposal(hw, approve_it: bool) -> int:
    from autohotfix.approve import approve

    hw.token_file.write_bytes(OPERATOR_TOKEN)
    os.chmod(hw.token_file, 0o600)
    s = Store(hw.bw.w.state)
    try:
        key = "lab" if approve_it else "LAB"  # an open one: any case takes the id
        n = load_live(hw.ctx.config_dir)[0]
        ev = {"base_version": n, "by": "ops", "reason": None}
        pid = s.add_proposal("person", None, f"hypervisors[{key}]", OPERATOR_VALUE, ev)
        if approve_it:
            approve(s, hw.ctx.config_dir, [pid], "ops", n)
    finally:
        s.close()
    return pid


@pytest.mark.parametrize("approve_it", [False, True])
def test_id_taken_during_probe_writes_nothing(hw, approve_it):
    """decision 0074 r5: the id check is repeated right before the write. A CLI proposal (or a
    CLI proposal approved into the config) that lands during the probe is neither superseded
    nor replaced, and the operator's token file is untouched."""
    hw.pend()
    pids = []
    errs = []

    def hook():
        try:
            pids.append(_cli_proposal(hw, approve_it))
        except Exception as e:  # noqa: BLE001 - surfaced below, not swallowed by the probe
            errs.append(repr(e))

    hw.pve.on_nodes = hook
    r = hw.post(hw.form())
    assert errs == []
    assert r["status"] == 303 and len(pids) == 1
    assert hw.token_file.read_bytes() == OPERATOR_TOKEN
    open_props = hw.props()
    if approve_it:
        assert open_props == []
        (conn,) = load_live(hw.ctx.config_dir)[1].hypervisors
        assert conn.token_id == "ops@pve!cli"
    else:
        assert [(p.id, p.value) for p in open_props] == [(pids[0], OPERATOR_VALUE)]
    assert hw.ledger("hypervisor_added") == []
    p = _failed(hw, "write")
    assert p["why"] == TAKEN
    assert hw.said() == f"hypervisor lab: {TAKEN}; nothing written"


def test_repeated_fingerprint_field_is_400_fingerprint(hw):
    hw.pend()
    r = hw.post(hw.form(fp_ok=None, fingerprint=FP.hex()) + [("fingerprint", FP.hex())])
    assert r["status"] == 400 and "bad request: fingerprint" in r["body"]
    assert hw.pve.connects == []


def test_newer_cert_read_survives_success(hw):
    """A newer hv_cert read (another tab) during the probe is not cleared by this submit."""
    hw.pend()
    newer = ("https://198.51.100.30:8006", hashlib.sha256(b"newer").digest())
    hw.pve.on_nodes = lambda: hw.ctx.sessions.set_pending_cert(hw.tok, *newer)
    assert hw.post(hw.form())["status"] == 303
    assert len(hw.props()) == 1
    assert hw.ctx.sessions.pending_cert(hw.tok) == newer


def test_newer_cert_read_survives_pin_failure(hw):
    hw.pend()
    hw.pve.der = b"another certificate"
    newer = ("https://198.51.100.30:8006", hashlib.sha256(b"newer").digest())
    real = hw.pve.__call__

    class Swap:
        def __call__(self, host, port, timeout):
            hw.ctx.sessions.set_pending_cert(hw.tok, *newer)
            return real(host, port, timeout)

    hw.ctx.hv_connect = Swap()
    assert hw.post(hw.form())["status"] == 303
    assert _failed(hw, "pin")
    assert hw.ctx.sessions.pending_cert(hw.tok) == newer


@pytest.mark.parametrize("where", ["validation", "write"])
def test_check_state_raising_is_cannot_tell(hw, monkeypatch, where):
    hw.pend()
    real = _act_hv.check_state

    def boom(*a, **k):
        if where == "validation" or not k.get("read_only"):
            raise RuntimeError("x")
        return real(*a, **k)

    monkeypatch.setattr(_act_hv, "check_state", boom)
    r = hw.post(hw.form())
    assert r["status"] == 303
    assert hw.said().startswith("hypervisor lab: cannot tell: RuntimeError")
    assert hw.pve.connects == []
    _no_writes(hw)


def test_bare_hvfailed_why_is_redacted(hw, monkeypatch):
    """0068 r7: a non-ProbeFailed HvFailed's own text passes the request's redactor before the
    ledger row and the message."""
    from autohotfix.hypervisor.base import HvFailed

    hw.pend()

    def boom(*a, **k):
        raise HvFailed(f"odd reply from {HOSTPART}")

    monkeypatch.setattr(_act_hv, "probe", boom)
    assert hw.post(hw.form())["status"] == 303
    why = _failed(hw, "api")["why"]
    assert HOSTPART not in why and why == "odd reply from <address of lab>"
    assert HOSTPART not in hw.said()
