# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Alerts end to end through the real `run` and `notify send` paths, with no network
(decisions 0038, 0061, 0063; the no-network rule of decision 0041).

One host is set up with `init`, bootstrapped and signed off with `proposals add` +
`proposals approve`. A change whose health check fails becomes needs-human; `notify send`
alerts once per channel, stays quiet an hour later, repeats at 23 h with the same title
(0038: a failure that continues keeps alerting), and sends RECOVERED after `needs-human ack`.
The kill switch alerts (low) and recovers; four hours with no run raise `no_run`, and a run
clears it. Steps 1-7 use a recording transport; the last pass uses the real transports against
a loopback HTTPS webhook (auth, pinned certificate) and a loopback SMTP server. Every clock is
injected; the sentinel secret appears in no ledger row, DB file and no stdout or stderr.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import ssl
from dataclasses import replace
from datetime import timedelta

import pytest

from autohotfix import _cli_run, cli
from autohotfix.approve import bootstrap
from autohotfix.notify import transports
from autohotfix.state import store as store_mod
from autohotfix.state.store import Store
from tests.engine.test_run import APP, LOOSE, NOW, OLD, Env, _body, _doc, _host
from tests.notify.servers import Http, Smtp, make_cert, server_ctx

SENTINEL = "e2e-SENTINEL-9c4f1a7b"
HOST = "web1"
HOOK, MAIL = "ops-hook", "ops-mail"
PKG = "examplepkg"


class Recorder:
    """A transport that accepts every send and keeps the `Send` it was given."""

    def __init__(self):
        self.sends: list = []

    def __call__(self, ch, send, secrets_dir, at):
        self.sends.append(send)


def _config(hook_port: int, pin: str, smtp_port: int) -> dict:
    host = _host(HOST, "192.0.2.10", [APP])
    host["approved"] = False  # signed off below with `proposals add` + approve
    doc = _doc(hosts=[host], breaker=LOOSE)
    doc["global"]["notify"] = [
        {"name": HOOK, "kind": "webhook", "url": f"https://127.0.0.1:{hook_port}/hook",
         "auth": True, "tls_fingerprint": pin},
        {"name": MAIL, "kind": "email", "smtp_host": "127.0.0.1", "port": smtp_port,
         "tls": "none", "from": "ahf@mail.example", "to": ["op@mail.example"]},
    ]  # fmt: skip
    return doc


@pytest.fixture
def servers(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("needs openssl")
    key, crt = make_cert(tmp_path_factory.mktemp("cert"))
    der = ssl.PEM_cert_to_DER_cert(crt.read_text())
    hook = Http().start(tls=server_ctx(key, crt))
    smtp = Smtp().start()
    try:
        yield hook, smtp, hashlib.sha256(der).hexdigest()
    finally:
        hook.close()
        smtp.close()


def test_alert_repeat_recovered_kill_no_run_end_to_end(tmp_path, monkeypatch, capsys, servers):
    """decisions 0038, 0061, 0063 (0041: no network): alert, quiet, 23 h repeat, RECOVERED,
    kill switch, no_run, then one real pass with the Bearer secret kept out of every record."""
    hook, smtp, pin = servers
    state, cfg, keys, secrets = (tmp_path / n for n in ("state.db", "cfg", "keys", "secrets"))
    clock = {"now": NOW}
    monkeypatch.setattr(store_mod, "_now", lambda: clock["now"].isoformat(timespec="microseconds"))
    monkeypatch.setattr(cli, "_now", lambda: clock["now"])
    outputs: list[str] = []

    def cli_(*argv: str) -> tuple[int, str]:
        code = cli.main(list(argv))
        out, err = capsys.readouterr()
        outputs.extend((out, err))
        return code, out

    base = ["--state", str(state), "--config-dir", str(cfg)]
    send_argv = ["notify", "send", *base, "--secrets-dir", str(secrets)]

    def notify() -> list[tuple[str, str, str, str]]:
        code, out = cli_(*send_argv)
        doc = json.loads(out)
        assert code == 0 and doc["outcome"] == "passed" and not doc["failed"], doc
        assert not doc["deferred"], doc
        return sorted((s["channel"], s["key"], s["event"], s["title"]) for s in doc["sent"])

    # 1. init, bootstrap, sign the host off; one webhook and one email channel
    assert cli_("init", *base, "--by", "alice")[0] == 0
    s = Store(state)
    try:
        bootstrap(cfg, _config(hook.port, pin, smtp.port), "alice", s)
    finally:
        s.close()
    code, out = cli_("proposals", "add", *base, "--by", "alice", "--path",
                     f"hosts[{HOST}].approved", "--value", "true", "--reason", "e2e")  # fmt: skip
    assert code == 0
    pid = out.split()[1]
    assert cli_("proposals", "approve", *base, "--base-version", "1", "--by", "alice", pid)[0] == 0
    secrets.mkdir(mode=0o700)
    (secrets / f"notify-{HOOK}.secret").write_text(SENTINEL + "\n")
    (secrets / f"notify-{HOOK}.secret").chmod(0o600)
    keys.mkdir()
    (keys / f"host-{HOST}.key").write_text("k")
    (keys / f"host-{HOST}.key").chmod(0o600)

    rec = Recorder()
    real_send = transports.send
    monkeypatch.setattr(transports, "send", rec)

    (tmp_path / "fakes").mkdir()
    fns = Env(tmp_path / "fakes", _doc())  # fakes only: its own DB and config are unused
    fns.lane.inv[(HOST, APP)] = {PKG: "1.0.0"}
    fns.fetcher.bodies[PKG] = _body({"1.0.0": OLD, "1.1.0": OLD})
    fns.outcomes[PKG] = ("failed", True)  # the health check after the install fails
    real_ctx = _cli_run._ctx

    def ctx(a):
        e = fns.ctx()
        return replace(real_ctx(a), make_runner=fns._runner, fetchers=e.fetchers,
                       now=lambda: clock["now"], lanes={"pip": fns.lane}, change=fns._change,
                       probe=e.probe, apt=e.apt, stale=e.stale, reboot=e.reboot,
                       prune=e.prune, lock_timeout_s=0.0,
                       osv_fetcher=None)  # fmt: skip

    monkeypatch.setattr(_cli_run, "_ctx", ctx)
    run_argv = ["run", *base, "--keys-dir", str(keys), "--known-hosts", str(tmp_path / "kh")]

    # 2. the change fails its health check: needs-human, one alert per channel
    assert cli_(*run_argv)[0] == 1
    assert [c[2] for c in fns.changes] == [PKG]
    code, out = cli_("needs-human", "list", "--state", str(state))
    (nh,) = json.loads(out)
    tag = nh["tag"]
    key = f"needs_human/{HOST}/{tag}"
    sent = notify()
    title = f"autohotfix: needs-human {HOST}"
    assert sent == [(HOOK, key, "alert", title), (MAIL, key, "alert", title)]
    assert all(HOST in s.title and tag in s.key and f"--tag {tag}" in s.body for s in rec.sends)
    assert {s.priority for s in rec.sends} == {"high"}
    fns.lane.inv[(HOST, APP)] = {PKG: "1.1.0"}  # nothing left to do on later runs

    # 3. an hour later: nothing
    clock["now"] = NOW + timedelta(hours=1)
    assert notify() == []

    # 4. 23 h after the alert: one repeat per channel, same title (a run at 22 h keeps no_run shut)
    clock["now"] = NOW + timedelta(hours=22)
    assert cli_(*run_argv)[0] == 0
    clock["now"] = NOW + timedelta(hours=23)
    assert notify() == [(HOOK, key, "alert", title), (MAIL, key, "alert", title)]

    # 5. ack: one RECOVERED per channel
    assert cli_("needs-human", "ack", "--state", str(state), "--host", HOST, "--tag", tag,
                "--by", "alice", "--reason", "rolled back, checked")[0] == 0  # fmt: skip
    rtitle = f"{title}: RECOVERED"
    assert notify() == [(HOOK, key, "recovered", rtitle), (MAIL, key, "recovered", rtitle)]

    # 6. kill switch: an alert (low), then RECOVERED when cleared
    assert cli_("kill", "set", "--state", str(state), "--by", "alice", "--reason", "maint")[0] == 0
    rec.sends.clear()
    ktitle = "autohotfix: kill switch set"
    assert notify() == [(HOOK, "kill_switch", "alert", ktitle), (MAIL, "kill_switch", "alert", ktitle)]  # fmt: skip
    assert {s.priority for s in rec.sends} == {"low"}
    assert cli_("kill", "clear", "--state", str(state), "--by", "alice", "--reason", "done")[0] == 0
    kr = f"{ktitle}: RECOVERED"
    assert notify() == [(HOOK, "kill_switch", "recovered", kr), (MAIL, "kill_switch", "recovered", kr)]  # fmt: skip

    # 7. four hours with no run: no_run; a run clears it
    clock["now"] = NOW + timedelta(hours=26)
    ntitle = "autohotfix: no run for 3 h"
    rec.sends.clear()
    assert notify() == [(HOOK, "no_run", "alert", ntitle), (MAIL, "no_run", "alert", ntitle)]
    assert {s.priority for s in rec.sends} == {"default"}  # decision 0061: needs-human is high
    assert cli_(*run_argv)[0] == 0
    nr_ = f"{ntitle}: RECOVERED"
    assert notify() == [(HOOK, "no_run", "recovered", nr_), (MAIL, "no_run", "recovered", nr_)]
    assert hook.requests == [] and smtp.messages == []  # the recorder took every send so far

    # 8. one pass with the real transports: loopback HTTPS webhook (auth) and loopback SMTP
    monkeypatch.setattr(transports, "send", real_send)
    assert cli_("kill", "set", "--state", str(state), "--by", "alice", "--reason", "again")[0] == 0
    assert notify() == [(HOOK, "kill_switch", "alert", ktitle), (MAIL, "kill_switch", "alert", ktitle)]  # fmt: skip
    ((method, path, headers, body),) = hook.requests
    assert (method, path) == ("POST", "/hook")
    assert headers["authorization"] == f"Bearer {SENTINEL}"
    assert json.loads(body)["key"] == "kill_switch" and SENTINEL.encode() not in body
    ((frm, rcpts, data),) = smtp.messages
    assert (frm, rcpts) == ("ahf@mail.example", ["op@mail.example"])
    assert SENTINEL.encode() not in data

    # the sentinel is in no ledger row, no DB file, no stdout and no stderr of any step
    s = Store(state)
    try:
        ledger = list(s.ledger())
    finally:
        s.close()
    kinds = [r.kind for r in ledger]
    assert kinds.count("notify_sent") == 16 and "notify_failed" not in kinds
    assert all(SENTINEL not in json.dumps(r.payload) for r in ledger)
    for f in tmp_path.glob("state.db*"):
        if f.is_file():
            assert SENTINEL.encode() not in f.read_bytes(), f
    assert len(outputs) >= 2 * 20 and all(SENTINEL not in o for o in outputs)
