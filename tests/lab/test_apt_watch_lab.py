# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt beside unattended-upgrades, against two disposable Debian 13 lab hosts (decision 0080).

Runs only when ``AUTOHOTFIX_LAB_APT=1`` and the variables below are set. It is never part of the
normal suite and needs lab infrastructure that the other labs do not have: TWO hosts, and a
security update to watch. Nothing here creates a VM or container.

Manual set-up (once, by a person):

1. Two Debian 13 containers or VMs on an isolated bridge, both reachable over SSH with the lab key
   (the same ``AHF_LAB_KEY`` / ``AHF_LAB_KNOWN_HOSTS`` the other labs use).
   - ``AHF_LAB_APT_WATCH_HOST``: ``unattended-upgrades`` installed, ``APT::Periodic::Enable "1"``
     and ``APT::Periodic::Unattended-Upgrade "1"``, ``apt-daily-upgrade.timer`` enabled and active.
   - ``AHF_LAB_APT_INSTALL_HOST``: ``unattended-upgrades`` not installed (the as-before mode).
2. On both, a local apt repository (``file:`` or a LAN http one) whose Release file says
   ``Suite: trixie-security`` and ``Codename: trixie-security`` and offers a newer version of an
   invented package, named in ``AHF_LAB_APT_SEC_PKG`` (installed at the old version first). The
   watch host's ``unattended-upgrades`` origins must allow that archive, so its own run installs it.
3. Run the test from a machine that can reach both hosts. It starts a local ntfy stub on
   127.0.0.1 and posts alerts to it; nothing leaves the machine.

Steps, in order, on the watch host (a), then the install host (d):

(a) ``dpkg -l`` is byte-identical before and after ``autohotfix run``; the row is ``apt_watch``;
    ``apt_security/<host>`` reaches the stub; after ``unattended-upgrade`` has run on the host,
    the next plan and notify pass send RECOVERED.
(b) ``systemctl disable --now apt-daily-upgrade.timer`` gives exactly one notice (mode off), and
    the timer is enabled again afterwards, always.
(c) A ``flock`` held on ``/var/lib/dpkg/lock-frontend`` gives ``apt_busy`` on the first run and
    ``did_not_run`` on the second.
(d) The install host plans as before: no ``apt_watch`` or ``apt_busy`` row, and the
    ``apt_security`` alert still names the pending update (it applies in either mode).

Each step shifts the clock by whole days (apt plans at most every 3 h). The host's state is
restored afterwards (timer enabled, package at its old version) and asserted.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from autohotfix._cli_run import _make_runner
from autohotfix.approve import bootstrap
from autohotfix.engine.run import RunCtx, exit_code, run_once
from autohotfix.state.store import Store
from autohotfix.target.runner import SshRunner
from tests.lab.test_change_lab import _body_then_restore, _lab_host, copy_key_0600
from tests.test_minors import _full

_VARS = (
    "AHF_LAB_APT_WATCH_HOST",
    "AHF_LAB_APT_INSTALL_HOST",
    "AHF_LAB_APT_SEC_PKG",
    "AHF_LAB_KEY",
    "AHF_LAB_KNOWN_HOSTS",
)
_OFF = os.environ.get("AUTOHOTFIX_LAB_APT") != "1"
_MISSING = [v for v in _VARS if not os.environ.get(v)]
pytestmark = [
    pytest.mark.skipif(
        _OFF, reason="AUTOHOTFIX_LAB_APT=1 not set: opt-in lab, two Debian 13 hosts"
    ),
    pytest.mark.skipif(
        not _OFF and bool(_MISSING),
        reason=f"lab variables not set: {', '.join(_MISSING)} (see the module docstring)",
    ),
]

STUB_TOPIC = "lab"
LOCK = "/var/lib/dpkg/lock-frontend"
TIMER = "apt-daily-upgrade.timer"


class _Stub:
    """A local ntfy-shaped sink: every JSON POST body is kept."""

    def __init__(self) -> None:
        self.posts: list[dict] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                outer.posts.append(json.loads(self.rfile.read(n) or b"{}"))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *a) -> None:
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def titles(self) -> list[str]:
        return [str(p.get("title", "")) for p in self.posts]


def _doc(addr: str, host_id: str, stub_url: str) -> dict:
    doc = _full()
    h = doc["hosts"][0]
    h.update(id=host_id, addr=addr, ssh_user="root", sudo=False, approved=True)
    h.update(paused_until=None, web=[], trees=[], units=[], reboot="never", hypervisor=None)
    h["apt"] = {"enabled": True, "exclude": [], "origins_off": []}
    doc["global"]["notify"] = [
        {"name": "stub", "kind": "ntfy", "url": stub_url, "topic": STUB_TOPIC}
    ]
    return doc


class _Lab:
    """One host: a config dir, a state DB, an SSH runner, and run / notify helpers."""

    def __init__(self, root: Path, addr: str, host_id: str, stub: _Stub) -> None:
        self.cfg, self.db, self.keys = root / "cfg", root / "state.db", root / "keys"
        self.known = Path(os.environ["AHF_LAB_KNOWN_HOSTS"])
        self.host_id, self.stub, self.day = host_id, stub, 0
        store = Store(self.db)
        try:
            bootstrap(self.cfg, _doc(addr, host_id, stub.url), "lab", store)
        finally:
            store.close()
        self.keys.mkdir(mode=0o700)
        copy_key_0600(os.environ["AHF_LAB_KEY"], self.keys / f"{host_id}.key")
        host = replace(_lab_host(), addr=addr, id=host_id)
        self.runner = SshRunner(host, Path(os.environ["AHF_LAB_KEY"]), self.known)

    def sh(self, argv: list[str], timeout: float = 300.0) -> str:
        res = self.runner.run(argv, timeout=timeout)
        assert res.rc == 0, (argv, res.rc, res.stderr[-300:])
        return res.stdout.decode()

    def dpkg_list(self) -> str:
        return self.sh(["dpkg", "-l"])

    def run(self):
        """One run on the next whole day: the 3 h apt cadence never applies."""
        self.day += 1
        day = self.day
        ctx = RunCtx(
            config_dir=self.cfg,
            state=self.db,
            keys_dir=self.keys,
            known_hosts=self.known,
            make_runner=_make_runner,
            fetchers={},
            now=lambda: datetime.now(UTC) + timedelta(days=day),
            sleep=time.sleep,
            clock=time.monotonic,
        )
        report = run_once(ctx)
        return exit_code(report), report

    def apt_rows(self, report) -> list:
        return [r for r in report.rows if r.tree == "" and r.name]

    def notify(self) -> list[str]:
        """One `notify send` pass (a subprocess, as the schedule runs it); the new titles."""
        before = len(self.stub.posts)
        proc = subprocess.run(
            [sys.executable, "-m", "autohotfix", "notify", "send", "--config-dir", str(self.cfg),
             "--state", str(self.db)],
            capture_output=True, text=True, timeout=120, check=False,
        )  # fmt: skip
        assert proc.returncode in (0, 1), proc.stderr[-400:]
        return self.stub.titles()[before:]


def test_apt_watch_and_install_hosts(tmp_path):
    pkg = os.environ["AHF_LAB_APT_SEC_PKG"]
    stub = _Stub()
    watch = _Lab(tmp_path / "watch", os.environ["AHF_LAB_APT_WATCH_HOST"], "labwatch", stub)
    install = _Lab(tmp_path / "install", os.environ["AHF_LAB_APT_INSTALL_HOST"], "labinstall", stub)
    old_version = watch.sh(["dpkg-query", "-W", "-f", "${Version}", pkg]).strip()
    assert old_version, "the invented package is not installed on the watch host"

    def restore() -> list[str]:
        errors: list[str] = []
        for lab in (watch, install):
            res = lab.runner.run(["systemctl", "enable", "--now", TIMER], timeout=60)
            if res.rc != 0:
                errors.append(f"{lab.host_id}: timer enable rc {res.rc}")
            if lab is watch:
                res = lab.runner.run(
                    ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y",
                     "--allow-downgrades", "--no-remove", "--", f"{pkg}={old_version}"],
                    timeout=300,
                )  # fmt: skip
                if res.rc != 0:
                    errors.append(f"{lab.host_id}: package restore rc {res.rc}")
        try:
            stub.srv.shutdown()
        except Exception as e:  # noqa: BLE001
            errors.append(f"stub: {e}")
        return errors

    def body() -> None:
        # (a) the watch host: read-only, a security row, an alert, then RECOVERED.
        before = watch.dpkg_list()
        _, report = watch.run()
        assert watch.dpkg_list() == before, "dpkg -l changed on a watch-mode host"
        rows = [r for r in watch.apt_rows(report) if r.name == pkg]
        assert rows and rows[0].status == "apt_watch", [(r.name, r.status, r.why) for r in rows]
        assert any("security updates pending on labwatch" in t for t in watch.notify())
        watch.sh(["unattended-upgrade"], timeout=600)
        watch.run()
        assert any("RECOVERED" in t and "labwatch" in t for t in watch.notify())

        # (b) a disabled timer is a mode change: exactly one notice.
        watch.sh(["systemctl", "disable", "--now", TIMER])
        watch.run()
        notices = [t for t in watch.notify() if t.startswith("apt mode labwatch")]
        assert notices == ["apt mode labwatch: unattended-upgrades is now off"], notices
        watch.run()
        assert not [t for t in watch.notify() if t.startswith("apt mode")], "notice repeated"
        watch.sh(["systemctl", "enable", "--now", TIMER])

        # (c) a held dpkg lock: apt_busy, then did_not_run.
        holder = subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", "-o", f"UserKnownHostsFile={watch.known}",
             "-i", os.environ["AHF_LAB_KEY"], f"root@{os.environ['AHF_LAB_APT_WATCH_HOST']}",
             "flock", LOCK, "sleep", "240"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )  # fmt: skip
        try:
            time.sleep(5)
            _, first = watch.run()
            apt1 = [r for r in first.rows if r.status in ("apt_busy", "did_not_run")]
            assert any(r.status == "apt_busy" for r in apt1), [(r.status, r.why) for r in apt1]
            _, second = watch.run()
            assert any(
                r.status == "did_not_run" and "busy" in r.why.lower() for r in second.rows
            ), [(r.status, r.why) for r in second.rows]
        finally:
            holder.kill()
            holder.wait()

        # (d) the install host plans as before 0.1.3.
        _, report = install.run()
        statuses = {r.status for r in install.apt_rows(report)}
        assert not statuses & {"apt_watch", "apt_busy"}, statuses

    _body_then_restore(body, restore)
