# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Observe and watch mode on the lab container, for real (decisions 0056, 0058).

Runs only when every variable of ``CT_VARS`` is set. A fresh `init`, `discover` of the
container's /32 only, a password `import` of it as ``AHF_LAB_IMPORT_USER`` (as in
test_onboard_lab), `inventory`, and every inventory proposal approved, with ``low_risk_during_watch: true`` proposed and approved
(it is off by default). The host stays unsigned (``approved: false``): it is under watch.

1. Three `observe sample` passes (`sample_all`, real ssh) with an injected clock 5 minutes
   apart. The first counts no requests or jobs by design. If the inventory found nginx or
   Apache, 7 requests are made before samples 2 and 3 by ``curl`` run ON the container (the
   test host opens no socket to it) and ``requests_total`` must grow by at least 7 each time;
   with no web server the request assertion is SKIPPED and reported as skipped, never as
   passed, and the requests section must be an honest zero with the access logs absent.
   Every sample must be ``sampled`` with nothing missing, the hour document's ``missing`` is
   empty, no observe table row and no ledger payload written from the first sample on holds
   the container's address, its hostname or a user name, and the access logs' sizes and
   mtimes are the same just before and just after each sample.
2. One `run` (the CLI, real registries). The operator first excludes every installed apt
   package except the lab's ``examplelib`` and ``examplesvc`` (as test_apt_lab: the host's own
   Debian packages are never touched; a hand version) and gives each tree unit a precheck
   with `proposals add` + `proposals approve` (0016, 0060 r2 as amended; never run under
   watch). No unit's ``ActiveEnterTimestamp`` changes (every
   inventory service and the four lab units; ``user@N`` / ``user-runtime-dir@N`` move with
   every ssh login and are only recorded), the boot id and PID 1's start time are
   unchanged, every row of a tree with a unit, the risky apt row and any stale or reboot row is
   ``watch``, and only the unitless tree and the any-hour apt batch apply.

Cleanup always runs: the import's authorized_keys line is removed as in test_onboard_lab and
root's authorized_keys is unchanged. What the run applied is NOT reverted here: the operator
rolls the container back to its lab snapshot afterwards (``pct rollback``) and verifies it.
Only the lab address is contacted; secrets are referenced by path only.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from autohotfix.config.write import config_lock, load_live, write_version
from autohotfix.observe.sample import sample_all
from autohotfix.state import inventory as inventory_doc
from autohotfix.state.store import Store
from autohotfix.target.runner import SshRunner
from tests.lab.test_change_lab import _body_then_restore
from tests.lab.test_net_lab import lab_env_set
from tests.lab.test_onboard_lab import (
    ak_state,
    cli,
    discover,
    ed25519_fp,
    home_of,
    imported,
    restore_ak,
    root_ak,
    root_session,
    sh,
)

CT_VARS = (
    "AHF_LAB_HOST",
    "AHF_LAB_KEY",
    "AHF_LAB_KNOWN_HOSTS",
    "AHF_LAB_IMPORT_USER",
    "AHF_LAB_IMPORT_PASSWORD_FILE",
)
LAB_UNITS = ("exampleapp.service", "examplenode.service", "exampleworker.service",
             "examplesvc.service")  # fmt: skip
UNITLESS = "/srv/examplesched"
APT_KEEP = ("examplelib", "examplesvc")  # auto and risky; examplefail's postinst fails
REQS = 7
# Started and stopped by logind with every ssh login (the test's own root session, the
# appliance's import user): a login, never a service restart.
LOGIN_UNIT = re.compile(r"(user|user-runtime-dir)@\d+\.service")
LOGS_SH = r"""for f in /var/log/apache2/*access*.log /var/log/nginx/*access*.log; do
  [ -f "$f" ] && stat -c '%n %s %Y' "$f"
done
exit 0
"""
OBSERVE_TABLES = ("observe_hosts", "observe_hours", "observe_cursors")


def _logs(root) -> str:
    return sh(root, ["sh", "-c", LOGS_SH])


def _web_ports(doc: dict) -> list[int]:
    web = doc.get("sections", {}).get("web", {})
    servers = (web.get("data") or {}).get("servers", []) if web.get("ok") else []
    return sorted({v.get("port") or 80 for s in servers for v in s.get("vhosts", [])} or
                  ({80} if servers else set()))  # fmt: skip


def _curl(root, port: int) -> None:
    url = f"http://127.0.0.1:{port}/"
    for _ in range(REQS):
        root.run(["curl", "-s", "-o", "/dev/null", "--max-time", "5", url], timeout=30.0)


def _hour_docs(state: Path, hid: str) -> list[dict]:
    with sqlite3.connect(f"file:{state}?mode=ro", uri=True) as c:
        rows = c.execute("SELECT doc FROM observe_hours WHERE host_id = ?", (hid,)).fetchall()
    return [json.loads(r[0]) for r in rows]


def _total(state: Path, hid: str, key: str) -> int:
    return sum(d.get(key, 0) for d in _hour_docs(state, hid))


def _max_ledger_id(state: Path) -> int:
    with sqlite3.connect(f"file:{state}?mode=ro", uri=True) as c:
        return c.execute("SELECT COALESCE(MAX(id), 0) FROM ledger").fetchone()[0]


def _dump(state: Path, since_id: int) -> dict[str, list]:
    """Every observe table row, and every ledger row written after ``since_id``."""
    out: dict[str, list] = {}
    with sqlite3.connect(f"file:{state}?mode=ro", uri=True) as c:
        for t in OBSERVE_TABLES:
            out[t] = [list(r) for r in c.execute(f"SELECT * FROM {t}")]  # fixed table names
        out["ledger"] = [list(r) for r in c.execute(
            "SELECT kind, host_id, payload FROM ledger WHERE id > ?", (since_id,))]  # fmt: skip
    return out


def _leaks(dump: dict, addr: str, words: set[str]) -> list[str]:
    """Each table holding the address, or a word as a whole token (never echoes the value)."""
    found = []
    for t, rows in dump.items():
        text = json.dumps(rows, sort_keys=True)
        if addr in text:
            found.append(f"the address in {t}")
        for i, w in enumerate(sorted(words)):
            if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(w)}(?![A-Za-z0-9_-])", text):
                found.append(f"name #{i} in {t}")
    return found


def _active_enter(root, units: list[str]) -> dict[str, str]:
    return {u: sh(root, ["systemctl", "show", "-p", "ActiveEnterTimestamp", "--value", "--", u])
            .strip() for u in units}  # fmt: skip


def _boot(root) -> tuple[str, str]:
    bid = sh(root, ["cat", "/proc/sys/kernel/random/boot_id"]).strip()
    pid1 = sh(root, ["cat", "/proc/1/stat"]).rsplit(")", 1)[1].split()[19]  # starttime
    return bid, pid1


def _versions(root, owner: str) -> dict[str, str]:
    q = ["dpkg-query", "-W", "-f", "${Package} ${Version}\\n", *APT_KEEP, "examplefail"]
    py = f"{UNITLESS}/venv/bin/python"
    idna = root.run([py, "-I", "-c", "import idna; print(idna.__version__)"], as_user=owner)
    return {"apt": sh(root, q).strip(), "idna": idna.stdout.decode().strip()}


def _operator_version(cfg: Path, hid: str, keep_out: list[str]) -> int:
    """The operator's apt exclusions (README hand edit: `hosts[<id>].apt` is not a `proposals
    add` path): the host's own packages are excluded, so the run touches only the lab's."""
    n, _ = load_live(cfg)
    doc = json.loads((cfg / f"v{n}.json").read_text())
    doc |= {"version": n + 1, "approved_by": "lab-test",
            "approved_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}  # fmt: skip
    (h,) = [x for x in doc["hosts"] if x["id"] == hid]
    h["apt"] = {"enabled": True, "exclude": keep_out, "origins_off": []}
    with config_lock(cfg):
        write_version(cfg, doc)
    assert load_live(cfg)[0] == n + 1
    return n + 1


def _add_prechecks(base: list[str], cfg: Path, hid: str) -> list[str]:
    """Each tree unit gets a precheck through `proposals add` + `proposals approve` (0016,
    0060 r2 as amended): inventory proposes none, and without one a unit tree's row is
    refused by 0016 before the watch narrows it. Under watch no precheck runs."""
    n, conf = load_live(cfg)
    (h,) = [x for x in conf.hosts if x.id == hid]
    pre = {"pip": "{}/venv/bin/python -I -c 'import sys'", "npm": "node -e 0"}
    of = {u: t for t in h.trees for u in t.units}
    ids: list[str] = []
    for u in h.units:
        if u.name in of and u.precheck is None:
            value = json.dumps(pre[of[u.name].kind].format(of[u.name].path))
            rc, out, err = cli("proposals", "add", *base, "--by", "lab-test", "--path",
                               f"hosts[{hid}].units[{u.name}].precheck", "--value", value)  # fmt: skip
            assert rc == 0, (rc, err)
            ids.append(out.split()[1])
    if ids:
        rc, out, err = cli("proposals", "approve", *base, "--base-version", str(n),
                           "--by", "lab-test", *ids)  # fmt: skip
        assert rc == 0, (rc, err)
        assert load_live(cfg)[0] == n + 1
    return [u.name for u in h.units if u.name in of and u.precheck is None]


@pytest.mark.skipif(not lab_env_set(CT_VARS), reason="AHF_LAB_* not set")
def test_observe_and_watch_lab(tmp_path):
    ct = os.environ["AHF_LAB_HOST"]
    kh = Path(os.environ["AHF_LAB_KNOWN_HOSTS"])
    user, pwfile = os.environ["AHF_LAB_IMPORT_USER"], os.environ["AHF_LAB_IMPORT_PASSWORD_FILE"]
    state, cfg = tmp_path / "state.db", tmp_path / "cfg"
    keys, khf = tmp_path / "keys", tmp_path / "known_hosts"
    base = ["--state", str(state), "--config-dir", str(cfg)]
    root = root_session(ct, kh, Path(os.environ["AHF_LAB_KEY"]))
    root_ak0 = root_ak(root)
    home = home_of(root, user)
    before = ak_state(root, home)
    observed: dict[str, object] = {}

    def body() -> None:
        found = discover(state, cfg, ct)  # `init`, then a scan of exactly the /32
        fp = ed25519_fp(kh, ct)
        assert set(found) == {ct} and fp in found[ct]["keys"], "discover did not see the host"
        with open(pwfile, "rb") as pw:
            rc, out, err = cli("import", *base, "--keys-dir", str(keys), "--known-hosts",
                               str(khf), "--tz", "UTC", "--user", user, "--host-key",
                               f"{ct}={fp}", "--by", "lab-test", "--password-stdin", ct,
                               stdin=pw)  # fmt: skip
        assert rc == 0, (rc, err)
        hid = imported(out)
        rc, out, err = cli("inventory", *base, "--keys-dir", str(keys), "--known-hosts",
                           str(khf), "--json")  # fmt: skip
        assert rc == 0, (rc, out, err)
        (row,) = json.loads(out)
        assert (row["host"], row["outcome"]) == (hid, "passed"), row
        rc, out, err = cli("proposals", "list", "--state", str(state), "--host", hid, "--json")
        assert rc == 0, (rc, err)
        ids = [str(p["id"]) for p in json.loads(out)]
        # the watch is off by default (launch review B7): turn it on, as the board's toggle does
        rc, out, err = cli("proposals", "add", *base, "--by", "lab-test", "--path",
                           f"hosts[{hid}].low_risk_during_watch", "--value", "true")  # fmt: skip
        assert rc == 0, (rc, err)
        ids.append(out.splitlines()[0].split()[1])
        rc, out, err = cli("proposals", "approve", *base, "--base-version", "1",
                           "--by", "lab-test", *ids)  # fmt: skip
        assert rc == 0, (rc, err)
        n, conf = load_live(cfg)
        (host,) = conf.hosts
        assert (host.approved, host.low_risk_during_watch) == (False, True), host
        owners = {t.owner for t in host.trees}
        units = {t.path: t.units for t in host.trees}
        assert units.get(UNITLESS) == (), units
        observed["approved"] = {"version": n, "trees": {p: list(u) for p, u in units.items()}}
        store = Store(state)
        try:
            doc = inventory_doc.latest(store, hid)
        finally:
            store.close()
        assert doc is not None
        services = list(doc["sections"]["services"]["data"]["names"])
        ports = _web_ports(doc)
        web_ok = bool(doc["sections"].get("web", {}).get("ok"))
        observed["web ports"] = ports

        # --- 1. three samples, injected clock 5 minutes apart, real ssh -------------------
        who = {ln.split()[0] for ln in sh(root, ["who"]).splitlines() if ln.split()}
        words = {"root", user, *owners, *who, sh(root, ["hostname"]).strip()}
        since = _max_ledger_id(state)
        t0 = datetime.now(UTC).replace(second=0, microsecond=0) - timedelta(minutes=10)

        def make(h, key):
            return SshRunner(h, key, khf)

        results, totals, log_pairs = [], [], []
        for i in range(3):
            if i and ports:
                for p in ports:
                    _curl(root, p)
            logs0 = _logs(root)
            store = Store(state)
            try:
                _, live = load_live(cfg)
                res = sample_all(live, store, make, (None, keys), t0 + timedelta(minutes=5 * i))
            finally:
                store.close()
            log_pairs.append((logs0, _logs(root)))
            results.append([(r.host_id, r.outcome, r.why) for r in res])
            totals.append(_total(state, hid, "requests_total"))
        observed["samples"] = results
        observed["requests_total"] = totals
        observed["access logs"] = [a for a, _ in log_pairs]
        for res in results:
            assert res == [(hid, "sampled", "")], res  # sampled, nothing missing
        hours = _hour_docs(state, hid)
        observed["hours"] = hours
        assert sum(d["samples"] for d in hours) == 3, hours
        assert all(d["missing"] == {} for d in hours), hours
        assert sum(d["requests_samples"] for d in hours) == 2, hours  # the first counts none
        for a, b in log_pairs:
            assert a == b, f"sampling changed an access log: {a!r} -> {b!r}"
        if ports:
            assert totals[1] - totals[0] >= REQS and totals[2] - totals[1] >= REQS, totals
            observed["request assertion"] = "passed"
        else:
            assert all(a == "" for a, _ in log_pairs), log_pairs  # no access logs at all
            assert totals == [0, 0, 0] and all(d["requests"] == {} for d in hours), hours
            observed["request assertion"] = (
                "SKIPPED: no nginx or Apache on the host"
                if web_ok
                else "SKIPPED: the inventory's web section was not read"
            )
        dump = _dump(state, since)
        # positive control: the dump really holds this host's rows, so "no leak" is not "no rows"
        assert [r for r in dump["observe_hosts"] if r[0] == hid], dump["observe_hosts"]
        assert [r for r in dump["observe_hours"] if r[0] == hid], dump["observe_hours"]
        observed["stored kinds"] = sorted({r[0] for r in dump["ledger"]})
        leaks = _leaks(dump, ct, words)
        assert not leaks, leaks

        # --- 2. one run under watch ----------------------------------------------------------
        pkgs = sh(root, ["dpkg-query", "-W", "-f", "${Package}\\n"]).split()
        _operator_version(cfg, hid, sorted(set(pkgs) - set(APT_KEEP)))
        observed["prechecks added"] = _add_prechecks(base, cfg, hid)
        observed["operator version"] = load_live(cfg)[0]
        with_pre = {u.name for u in load_live(cfg)[1].hosts[0].units if u.precheck}
        assert set(observed["prechecks added"]) <= with_pre, with_pre
        watched = sorted(set(services) | set(LAB_UNITS))
        enter0, boot0 = _active_enter(root, watched), _boot(root)
        idle = [u for u in LAB_UNITS if not enter0[u]]
        assert not idle, f"lab units not active before the run (the check would be vacuous): {idle}"
        owner = next(t.owner for t in host.trees if t.path == UNITLESS)
        ver0 = _versions(root, owner)
        rc, out, err = cli("run", *base, "--keys-dir", str(keys), "--known-hosts", str(khf))
        observed["run rc"] = (rc, err.strip()[-500:])
        summary = json.loads(out)
        rows = [(r["tree"], r["name"], r["status"], r.get("why")) for r in summary["rows"]]
        observed["run rows"] = rows
        observed["run changes"] = [(c.get("tree"), c.get("name"), c.get("outcome"))
                                   for c in summary["changes"]]  # fmt: skip
        enter1, boot1 = _active_enter(root, watched), _boot(root)
        ver1 = _versions(root, owner)
        observed["versions"] = {"before": ver0, "after": ver1}
        moved = {u: (enter0[u], enter1[u]) for u in watched if enter0[u] != enter1[u]}
        observed["login units moved"] = sorted(u for u in moved if LOGIN_UNIT.fullmatch(u))
        moved = {u: v for u, v in moved.items() if not LOGIN_UNIT.fullmatch(u)}
        assert not moved, f"units restarted during the watch run: {moved}"
        assert boot1 == boot0, (boot0, boot1)
        unit_trees = {p for p, u in units.items() if u}
        have = {(t, n) for t, n, _, _ in rows}
        assert unit_trees and all(any(t == p for t, _ in have) for p in unit_trees), (
            unit_trees,
            have,
        )
        assert ("apt", "examplesvc") in have, have
        assert any(t == "stale" for t, _ in have), have
        for tree, name, status, why in rows:
            if tree in unit_trees or tree == "stale" or (tree, name) == ("apt", "examplesvc"):
                assert status == "watch", (tree, name, status)
            if status.startswith("apply"):
                assert tree == UNITLESS or (tree, name) == ("apt", "examplelib"), (tree, name)
            if status == "watch":
                assert "waits for sign-off" in why and "(decision 0058)" in why, why
        assert all(c["outcome"] == "passed" for c in summary["changes"]), summary["changes"]
        applied = {(c["tree"], c["name"]) for c in summary["changes"]}
        observed["applied"] = sorted(applied)
        assert applied == {(UNITLESS, "idna"), ("apt", "examplelib")}, applied
        assert ver1["idna"] != ver0["idna"] and "examplelib 1.1" in ver1["apt"], ver1
        # Last: a host under watch has no reboot work (0058 r4), so nothing may be did_not_run.
        reboot = [(s, w) for t, _, s, w in rows if t == "reboot"]
        assert all(s == "watch" for s, _ in reboot), reboot
        assert rc == 0 and summary["outcome"] == "passed", (rc, summary["reason"])

    _body_then_restore(body, lambda: restore_ak(root, user, home, before, observed))
    assert root_ak(root) == root_ak0, "CT root authorized_keys changed"
    print("LAB-ROOT-AK", root_ak(root)[:16])
