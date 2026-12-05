# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The onboarding forms of the host page and of /setup that need no secret (launch review B8;
decision 0069 as amended 2026-12-05), dispatched by `_act` beside the control actions:

- `unit_set`: a configured unit's `pickup`, `precheck` and `health`;
- `reboot_policy`: a host's `reboot` and its reboot window (`windows.reboot`);
- `watch_set`: a host's `low_risk_during_watch` (decision 0058);
- `notify_remove`: drop one alert channel from `global.notify`;
- `notify_test`: one test message on a configured channel (`notify.run.notify_test`, the
  function `autohotfix notify test` calls), run outside the writer lock (`NO_LOCK`).

The first four are `person` proposals made by `actions.person_propose`, the function `proposals
add` uses (0060): the person approves them on the proposals page like every other proposal.
Nothing writes the config here, and these rows carry no ledger row: the proposal is the record
(as sign-off, 0070 r7). `_act` has already checked the Origin, session and CSRF, each field's
shape (`FIELD_OK`), who and why, the host, the config and the writable state, and holds the
store under its lock. Before any write: an unchanged value, a unit the config does not define
or an open proposal on the same path is refused; every value is checked together through the
full loader (`_person.check` on the document with the earlier values applied), so one submit
writes all of its proposals or none.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from autohotfix import _person, actions
from autohotfix._actions_proposals import _current
from autohotfix._ids import HOST_ID_RE
from autohotfix.config import _path

NAMES = ("unit_set", "reboot_policy", "watch_set", "notify_remove", "notify_test")
# run by `_act` with no store and outside its writer lock: `notify_test` opens its own store
# for its one row, and its network send must not stall every other board write (fix round 1)
NO_LOCK = ("notify_test",)
NOTIFY = "global.notify"
PICKUPS = ("keep", "restart", "reload", "drain", "graceful", "never")
REBOOTS = ("keep", "allowed", "ask", "never")
_SPAN = r"[0-2][0-9]:[0-5][0-9]-[0-2][0-9]:[0-5][0-9]"
_WINDOW_RE = re.compile(rf"\A(?:|keep|none|{_SPAN}(?:, ?{_SPAN}){{0,7}})\Z")
_UNIT_RE = re.compile(rf"\A{_person._UNIT}\Z")
OPEN = "a proposal for {} is already open: approve or reject it on Proposals first"
NOTHING = "nothing to change: every value is already the configured one"
WATCH_TEXT = (
    "When on, this host gets the changes that need no restart, reload or reboot (the any-hour "
    "apt batch and updates of trees with no unit) while it waits for sign-off (decision 0058)."
)


def _line(limit: int):
    """A one-line text field of at most `limit` characters ('' allowed)."""
    return lambda v: len(v) <= limit and not any(c in v for c in "\x00\r\n")


FIELD_OK: dict[str, Any] = {
    "unit": lambda v: _UNIT_RE.fullmatch(v) is not None,
    "how": lambda v: v in PICKUPS,
    "how_arg": _line(500),
    "check_cmd": _line(1000),
    "health_url": _line(500),
    "health_expect": lambda v: v == "" or re.fullmatch(r"[1-5][0-9]{2}", v) is not None,
    "health_clear": lambda v: v in ("no", "yes"),
    "reboot": lambda v: v in REBOOTS,
    "reboot_window": lambda v: _WINDOW_RE.fullmatch(v) is not None,
    "watch": lambda v: v in ("on", "off"),
    "channel": lambda v: HOST_ID_RE.fullmatch(v) is not None,
}
FIELDS: dict[str, tuple[str, ...]] = {
    "unit_set": (
        "host",
        "unit",
        "how",
        "how_arg",
        "check_cmd",
        "health_url",
        "health_expect",
        "health_clear",
    ),
    "reboot_policy": ("host", "reboot", "reboot_window"),
    "watch_set": ("host", "watch"),
    "notify_remove": ("channel",),
    "notify_test": ("channel",),
}


def _raw_host(doc: dict, hid: str) -> dict:
    hosts = doc.get("hosts") if isinstance(doc.get("hosts"), list) else []
    return next((h for h in hosts if isinstance(h, dict) and h.get("id") == hid), {})


def _unit_changes(f: dict[str, str], doc: dict) -> list[tuple[str, Any]] | str:
    host, name = f["host"], f["unit"]
    units = _raw_host(doc, host).get("units") or []
    unit = next((u for u in units if isinstance(u, dict) and u.get("name") == name), None)
    if unit is None:
        return (f"unit {name} is not in the config of {host}: approve the inventory proposal "
                "that adds it first")  # fmt: skip
    base = f"hosts[{host}].units[{name}]"
    out: list[tuple[str, Any]] = []
    kind, arg = f["how"], f["how_arg"].strip()
    if arg and kind not in ("drain", "graceful"):  # fix round 1 M6: never silently ignored
        return f"pickup {kind} takes no seconds or command: leave that field empty"
    if kind != "keep":
        if kind in ("drain", "graceful") and not arg:
            return f"pickup {kind} needs " + ("seconds" if kind == "drain" else "a command")
        pickup = f"{kind}:{arg}" if kind in ("drain", "graceful") else kind
        if pickup != unit.get("pickup"):
            out.append((f"{base}.pickup", pickup))
    if (pre := f["check_cmd"].strip()) and pre != unit.get("precheck"):
        out.append((f"{base}.precheck", pre))
    if f["health_clear"] == "yes":
        if unit.get("health"):
            out.append((f"{base}.health", []))
    elif url := f["health_url"].strip():
        health = [{"url": url, "expect": int(f["health_expect"] or "200")}]
        if health != unit.get("health"):
            out.append((f"{base}.health", health))
    return out


def _windows(spec: str, old: dict) -> dict:
    spans = [] if spec == "none" else [s.strip().split("-") for s in spec.split(",")]
    new = copy.deepcopy(old)
    new["reboot"] = spans
    if not spans:
        new.pop("reboot", None)  # no key: the loader's "never", as an empty list
    return new


def _reboot_changes(f: dict[str, str], doc: dict) -> list[tuple[str, Any]]:
    host = f["host"]
    raw = _raw_host(doc, host)
    out: list[tuple[str, Any]] = []
    if f["reboot"] != "keep" and f["reboot"] != raw.get("reboot", "ask"):
        out.append((f"hosts[{host}].reboot", f["reboot"]))
    spec = f["reboot_window"].strip()
    if spec not in ("", "keep"):
        old = raw.get("windows") if isinstance(raw.get("windows"), dict) else {}
        new = _windows(spec, old)
        if new.get("reboot", []) != old.get("reboot", []):
            out.append((f"hosts[{host}].windows", new))
    return out


def _notify_changes(f: dict[str, str], doc: dict) -> list[tuple[str, Any]] | str:
    g = doc.get("global") if isinstance(doc.get("global"), dict) else {}
    chans = list(g.get("notify") or [])
    want = f["channel"].lower()
    keep = [c for c in chans if not (isinstance(c, dict) and str(c.get("name")).lower() == want)]
    if len(keep) == len(chans):
        return f"no alert channel named {f['channel']} in the live config"
    return [(NOTIFY, keep)]


def propose(store, ctx, who, changes: list[tuple[str, Any]], doc: dict) -> actions.Result:
    """The `person` proposals of `changes`, all or none: each path must have no open proposal
    and the values must load together; then one `person_propose` per change. Code 0 with out
    the list of proposal ids, else 2 with the refusal."""
    if not changes:
        return actions.Result(2, NOTHING)
    open_paths = {p.path for p in store.open_proposals()}
    for path, _ in changes:
        if path in open_paths:
            return actions.Result(2, OPEN.format(path))
    probe = copy.deepcopy(doc)
    for path, value in changes:
        if bad := _person.check(probe, path, value):
            return actions.Result(2, bad)
        _path.apply(probe, path, copy.deepcopy(value))
    ids: list[int] = []
    for path, value in changes:
        r = actions.person_propose(store, ctx.config_dir, path, value, who.by, who.reason, "board")
        if r.code != 0:  # only a race with the CLI: say what was already added
            done = f" (already added: {', '.join(f'#{i}' for i in ids)})" if ids else ""
            return actions.Result(2, f"{r.out}{done}")
        ids.append(r.out[0])
    return actions.Result(0, ids)


def _test(f: dict[str, str], ctx) -> actions.Result:
    from autohotfix.notify import run as nr  # looked up per call: one spy fakes both paths

    nctx = nr.NotifyCtx(ctx.config_dir, ctx.state, ctx.secrets_dir, ctx.clock)
    code, out = nr.notify_test(nctx, f["channel"])
    if isinstance(out, str):
        return actions.Result(2 if code == 2 else 1, out)
    if out["accepted"]:
        return actions.Result(0, f"test message on {f['channel']}: accepted")
    return actions.Result(1, f"test message on {f['channel']}: not accepted: {out['why']}")


def call(name: str, f: dict[str, str], store, ctx, cfg, who) -> actions.Result:
    """Code 0 done (out: the proposal ids, or the message of `notify_test`), else a refusal."""
    if name == "notify_test":
        return _test(f, ctx)
    try:
        _, doc = _current(ctx.config_dir)
    except Exception as e:  # noqa: BLE001 - the type only (0068 r7)
        return actions.Result(2, f"cannot read the live config: {type(e).__name__}")
    changes: list[tuple[str, Any]] | str
    if name == "unit_set":
        changes = _unit_changes(f, doc)
    elif name == "reboot_policy":
        changes = _reboot_changes(f, doc)
    elif name == "watch_set":
        on = f["watch"] == "on"
        h = next(h for h in cfg.hosts if h.id == f["host"])
        path = f"hosts[{f['host']}].low_risk_during_watch"
        changes = [] if h.low_risk_during_watch == on else [(path, on)]
    else:
        changes = _notify_changes(f, doc)
    if isinstance(changes, str):
        return actions.Result(2, changes)
    return propose(store, ctx, who, changes, doc)


def outcome(name: str, r: actions.Result) -> tuple[str, str]:
    if name == "notify_test":
        word = {0: "done", 1: "failed"}.get(r.code, "refused")
        return word, f"{word}: {r.out}"
    if r.code != 0:
        return "refused", f"refused: {r.out}"
    ids = ", ".join(f"#{i}" for i in r.out)
    return "done", f"done: proposal {ids} added: approve on Proposals"
