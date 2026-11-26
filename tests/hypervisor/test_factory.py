# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`factory.backend_for`: the Backend of one connection, by kind (decisions 0050, 0051).
Nothing is contacted: building a backend sends nothing."""

from __future__ import annotations

import pytest

from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.factory import backend_for
from autohotfix.hypervisor.hyperv import HypervBackend
from autohotfix.hypervisor.proxmox import ProxmoxBackend
from autohotfix.hypervisor.secret import SecretProblem
from autohotfix.hypervisor.vmware import VmwareBackend
from autohotfix.hypervisor.vmware_soap import VimSession

PIN = bytes(range(32))
PVE = HypervisorConn("lab", "proxmox", "https://pve1.example:8006", "autohotfix@pve!snap",
                     None, None, None, PIN)  # fmt: skip
ESX = HypervisorConn("esx", "vmware", "https://[2001:db8::5]", None, "autohotfix", None, None,
                     PIN)  # fmt: skip
HYV = HypervisorConn("hv1", "hyperv", None, None, None, "hv1.example", "ahf", None)
SUFFIX = {"proxmox": "token", "vmware": "password", "hyperv": "key"}


def _secret(d, conn, text="s3cret-value"):
    p = d / f"{conn.kind}-{conn.id}.{SUFFIX[conn.kind]}"
    p.write_text(text)
    p.chmod(0o600)
    return p


def test_factory_by_kind(tmp_path):
    """decisions 0050, 0051: proxmox gets PveApi over PinnedHttps (url host and port, the
    pin), vmware a fresh VimSession per use (no port means 443), hyperv a PsRunner with the
    key file's path and the run's known_hosts. The secret is read from the secrets dir."""
    kh = tmp_path / "known_hosts"
    for c in (PVE, ESX, HYV):
        _secret(tmp_path, c)
    pve = backend_for(PVE, tmp_path, kh)
    assert isinstance(pve, ProxmoxBackend)
    https = pve._api._https
    assert (https.host, https.port, https.fingerprint, https.kind) == (
        "pve1.example", 8006, PIN, "proxmox")  # fmt: skip
    assert pve._api._auth == "PVEAPIToken=autohotfix@pve!snap=s3cret-value"
    esx = backend_for(ESX, tmp_path, kh)
    assert isinstance(esx, VmwareBackend)
    s1, s2 = esx._session(), esx._session()
    assert isinstance(s1, VimSession) and s1 is not s2
    assert (s1._https.host, s1._https.port, s1._https.kind) == ("2001:db8::5", 443, "vmware")
    hyv = backend_for(HYV, tmp_path, kh)
    assert isinstance(hyv, HypervBackend)
    r = hyv._r
    assert r.key_path == tmp_path / "hyperv-hv1.key" and r.known_hosts == kh


@pytest.mark.parametrize("conn", [PVE, ESX, HYV])
def test_missing_secret_is_a_secret_problem(tmp_path, conn):
    """decision 0044: a missing secret file raises SecretProblem naming the path."""
    with pytest.raises(SecretProblem, match="missing"):
        backend_for(conn, tmp_path, tmp_path / "kh")


def test_loose_secret_mode_is_refused(tmp_path):
    """decision 0044: mode other than 0600 is refused; the contents are never shown."""
    _secret(tmp_path, PVE).chmod(0o644)
    with pytest.raises(SecretProblem) as e:
        backend_for(PVE, tmp_path, tmp_path / "kh")
    assert "0644" in str(e.value) and "s3cret" not in str(e.value)


def test_unusable_url_is_hv_failed(tmp_path):
    """decision 0050: a connection without a usable https origin builds nothing."""
    bad = HypervisorConn("lab", "proxmox", "https://pve1.example:99999", "autohotfix@pve!snap",
                         None, None, None, PIN)  # fmt: skip
    _secret(tmp_path, bad)
    with pytest.raises(HvFailed, match="no usable https url"):
        backend_for(bad, tmp_path, tmp_path / "kh")
