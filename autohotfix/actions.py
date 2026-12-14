# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The control and proposal writes, one implementation for the CLI and the board (0069 r2, 0011).

Each function reads the controls, refuses with the CLI's own text or appends ONE ledger row,
and returns a Result: code 0 (done, `out` is the CLI's JSON dict) or 2 (refused, `out` is the
refusal text). Reader errors (ControlUnreadable, sqlite3.Error, ValueError) are NOT caught:
the caller says "cannot tell" and nothing was written (0021). `via=None` writes the CLI's
payload byte for byte; `via="board"` adds only `"via": "board"` (0069). Decisions 0011, 0023,
0025, 0033, 0034, 0048 rulings J and U. The proposal actions live in `_actions_proposals`
(decision 0070 r3) and are re-exported here.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from autohotfix._actions_proposals import person_propose, proposals_approve, proposals_reject
from autohotfix._cli_args import MAX_WHO_WHY, one_line
from autohotfix._result import Result
from autohotfix.config.model import Config
from autohotfix.engine._run_net_block import backup_block
from autohotfix.state import bad_releases as br
from autohotfix.state import controls as c
from autohotfix.state import needs_human as nh
from autohotfix.state import pkg_holds as ph
from autohotfix.state.holds import RELEASE, open_holds
from autohotfix.state.store import Store

__all__ = [
    "PAUSE_FOR", "PKG_HOLD_FOR", "Result", "Who", "bad_release_release", "breaker_resume",
    "check_who", "flag_json",
    "hold_release", "kill", "needs_human_ack", "pause_release", "pause_set", "person_propose",
    "pkg_hold_release", "pkg_hold_set", "proposals_approve", "proposals_reject", "unknown_host",
]  # fmt: skip
PAUSE_FOR: dict[str, timedelta] = {
    "1h": timedelta(hours=1),
    "4h": timedelta(hours=4),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
}
PKG_HOLD_FOR: dict[str, timedelta] = {
    "1d": timedelta(days=1),
    "7d": timedelta(days=7),
    "14d": timedelta(days=14),
    "30d": timedelta(days=30),
}


@dataclass(frozen=True)
class Who:
    """Who and why, validated: a value that is not already one stripped printable line of
    at most MAX_WHO_WHY characters raises ValueError(<field>) (decision 0011)."""

    by: str
    reason: str

    def __post_init__(self) -> None:
        for name in ("by", "reason"):
            v = getattr(self, name)
            if not (
                isinstance(v, str)
                and v == v.strip()
                and v
                and v.isprintable()
                and len(v) <= MAX_WHO_WHY
            ):
                raise ValueError(name)


def check_who(by: object, reason: object) -> str | None:
    """The name of the first bad field ("by" or "reason"), or None. The `one_line` rules."""
    for name, value in (("by", by), ("reason", reason)):
        if not isinstance(value, str):
            return name
        try:
            one_line(value)
        except argparse.ArgumentTypeError:
            return name
    return None


def flag_json(f: c.Flag | None) -> dict:
    if f is None:
        return {"set": False, "since": None, "by": None, "reason": None}
    return {"set": True, "since": f.since, "by": f.by, "reason": f.reason}


def unknown_host(cfg: Config, host: str | None) -> str | None:
    if host is not None and all(h.id != host for h in cfg.hosts):
        return f"unknown host {host}"
    return None


def _payload(who: Who, via: str | None, **extra: str) -> dict:
    if via not in (None, "board"):
        raise ValueError(f"via {via!r}")
    p: dict = {"by": who.by, "reason": who.reason} | extra
    if via is not None:
        p["via"] = via
    return p


def kill(store: Store, action: Literal["set", "clear"], who: Who, via: str | None) -> Result:
    if action not in ("set", "clear"):
        raise ValueError(action)
    flag = c.kill_switch(store)
    if (action == "set") == (flag is not None):
        return Result(2, f"kill switch is already {'set' if flag else 'clear'}")
    store.ledger_append(c.KILL_SET if action == "set" else c.KILL_CLEAR, None, _payload(who, via))
    return Result(0, flag_json(c.kill_switch(store)))


def pause_set(
    store: Store,
    cfg: Config,
    host: str,
    for_: timedelta,
    now: datetime,
    who: Who,
    via: str | None,
) -> Result:
    if (bad := unknown_host(cfg, host)) is not None:
        return Result(2, bad)
    # an unreadable control row refuses the write (fail closed)
    open_ = c.pauses(store, now).get(host)
    until_dt = (now + for_).astimezone(UTC)
    if open_ is not None and until_dt < open_.until:  # final review I5: never shorten
        return Result(
            2,
            f"host already paused until {open_.until.isoformat()} by {open_.by}; "
            "release it first to shorten",
        )
    until = until_dt.isoformat()
    store.ledger_append(c.PAUSE, host, _payload(who, via, until=until))
    return Result(0, {"host": host, "until": until})


def pause_release(
    store: Store, cfg: Config, host: str, now: datetime, who: Who, via: str | None
) -> Result:
    if (bad := unknown_host(cfg, host)) is not None:
        return Result(2, bad)
    live = c.pause_sources(cfg, store, host, now)
    ledger = next((s for s in live if s.source == "ledger"), None)
    cfg_src = next((s for s in live if s.source == "config"), None)
    if ledger is None:
        if cfg_src is not None:
            return Result(
                2,
                f"host {host!r} is paused in the config (paused_until "
                f"{cfg_src.until.isoformat()}); edit the config to lift it (decision 0045)",
            )
        return Result(2, f"no open pause for host {host!r}")
    store.ledger_append(c.PAUSE_RELEASE, host, _payload(who, via))
    out = {"released": host, "source": "ledger", "until": ledger.until.isoformat()}
    if cfg_src is not None:
        out["config_pause_still_holds_until"] = cfg_src.until.isoformat()
    return Result(0, out)


def _pkg_scope(cfg: Config, host: str, tree: str, package: str) -> tuple[str, str] | str:
    """(tree, normalized package), or the refusal text."""
    if (bad := unknown_host(cfg, host)) is not None:
        return bad
    if not isinstance(package, str) or not package.strip() or package != package.strip():
        return "package must be one name with no surrounding space"
    if ph.PACKAGE_RE.fullmatch(package) is None:
        return "package must be one exact name: letters, digits and . _ / @ + - (no wildcards)"
    h = next(h for h in cfg.hosts if h.id == host)
    if tree == "apt":
        kind = "apt"
    else:
        t = next((t for t in h.trees if t.path == tree), None)
        if t is None:
            return f"host {host!r} has no tree {tree!r} (use its configured path, or apt)"
        kind = t.kind
    return tree, ph.normalize(kind, package)


def _pkg_name_ok(package: object) -> bool:
    return isinstance(package, str) and ph.PACKAGE_RE.fullmatch(package) is not None


def _pkg_unconfigured(cfg: Config, host: str, tree: str) -> bool:
    """The host, or the (non-apt) tree of a configured host, is not in the config."""
    h = next((h for h in cfg.hosts if h.id == host), None)
    if h is None:
        return isinstance(host, str) and bool(host)
    return tree != "apt" and all(t.path != tree for t in h.trees)


def pkg_hold_set(
    store: Store,
    cfg: Config,
    host: str,
    tree: str,
    package: str,
    for_: timedelta,
    now: datetime,
    who: Who,
    via: str | None,
) -> Result:
    scope = _pkg_scope(cfg, host, tree, package)
    if isinstance(scope, str):
        return Result(2, scope)
    tree, pkg = scope
    if not timedelta(0) < for_ <= ph.MAX:
        return Result(2, "a package hold lasts more than 0 and at most 30 days (decision 0081)")
    open_ = ph.open_pkg_holds(store, now).get((host, tree, pkg))  # unreadable row: refuse
    until_dt = (now + for_).astimezone(UTC)
    if open_ is not None and until_dt < open_.until:
        return Result(
            2,
            f"package {pkg!r} on {host}/{tree} is already held until "
            f"{open_.until.isoformat()} by {open_.by}; release it first to shorten",
        )
    until = until_dt.isoformat()
    store.ledger_append(ph.SET, host, _payload(who, via, tree=tree, package=pkg, until=until))
    return Result(0, {"host": host, "tree": tree, "package": pkg, "until": until})


def pkg_hold_release(
    store: Store,
    cfg: Config,
    host: str,
    tree: str,
    package: str,
    now: datetime,
    who: Who,
    via: str | None,
) -> Result:
    scope = _pkg_scope(cfg, host, tree, package)
    holds = ph.open_pkg_holds(store, now)  # unreadable row: refuse
    if isinstance(scope, str):
        # final review M3: the tree or the host left the config after the package hold was
        # set. Its kind is unknown, so only the exact stored key releases it; set still refuses.
        if not _pkg_unconfigured(cfg, host, tree) or not _pkg_name_ok(package):
            return Result(2, scope)
        if (host, tree, package) not in holds:
            return Result(2, f"no open package hold for {package!r} on {host}/{tree}")
        scope = (tree, package)
    tree, pkg = scope
    open_ = holds.get((host, tree, pkg))
    if open_ is None:
        return Result(2, f"no open package hold for {pkg!r} on {host}/{tree}")
    store.ledger_append(ph.RELEASE, host, _payload(who, via, tree=tree, package=pkg))
    return Result(
        0, {"released": pkg, "host": host, "tree": tree, "until": open_.until.isoformat()}
    )


def bad_release_list(store: Store) -> list[dict]:
    """The open bad releases (decision 0082), as `bad-release list` prints them."""
    return [
        {
            "kind": b.kind,
            "package": b.package,
            "version": b.version,
            "host": b.host,
            "tree": b.tree,
            "at": b.at,
            "cause": b.cause,
            "tag": b.tag,
        }
        for _, b in sorted(br.open_bad_releases(store).items())
    ]


def bad_release_release(
    store: Store, kind: str, package: str, version: str, who: Who, via: str | None
) -> Result:
    """Lift one open bad release (decision 0082): `bad_release_release` (kind, package,
    version, by, reason), host_id None. Refuses (writes nothing) a bad shape or nothing open."""
    if kind not in br.LANES:
        return Result(2, f"--kind must be one of {', '.join(br.LANES)} (decision 0082)")
    if not (isinstance(package, str) and ph.PACKAGE_RE.fullmatch(package)):
        return Result(2, f"bad package name {package!r} (no wildcards, decision 0082)")
    if not (isinstance(version, str) and br.VERSION_RE.fullmatch(version)):
        return Result(2, f"bad version {version!r} (decision 0082)")
    pkg = ph.normalize(kind, package)
    open_ = br.open_bad_releases(store)  # unreadable row: refuse
    got = [b for b in open_.values() if b.kind == kind
           and ph.normalize(kind, b.package) == pkg
           and br.same_version(kind, b.version, version)]  # fmt: skip
    if not got:
        return Result(2, f"no open bad release {pkg} {version} ({kind})")
    b = got[0]
    store.ledger_append(
        br.RELEASE, None, _payload(who, via, kind=kind, package=b.package, version=b.version)
    )
    return Result(0, {"released": f"{b.package}=={b.version}", "kind": kind, "host": b.host,
                      "tree": b.tree, "at": b.at})  # fmt: skip


def hold_release(store: Store, host: str, who: Who, via: str | None) -> Result:
    holds = open_holds(store)
    if host not in holds:
        return Result(2, f"no open hold for host {host!r}")
    store.ledger_append(RELEASE, host, {"host": host} | _payload(who, via))
    return Result(0, {"released": host, "since": holds[host].since})


def needs_human_ack(store: Store, host: str, tag: str, who: Who, via: str | None) -> Result:
    open_ = nh.open_needs_human(store)
    rows = store.ledger(host)
    lost = any(  # 0048 ruling J: an ack also closes a lost safety net's row
        r.kind == "safety_net_lost" and r.payload.get("tag") == tag for r in rows
    )
    parked = (b := backup_block(rows)) is not None and b[0] == tag  # 0048 ruling U
    if not (lost or parked) and not any(n.host == host and n.tag == tag for n in open_):
        return Result(2, f"no open needs-human result for host {host!r} tag {tag!r}")
    store.ledger_append(nh.ACK, host, {"tag": tag} | _payload(who, via))
    out: dict = {"acked": tag, "host": host}
    notes = []
    if lost:
        notes.append(f"closes the safety_net_lost row of tag {tag} and also any open "
                     f"needs-human result of tag {tag}")  # fmt: skip
    if parked:
        notes.append(f"backup nets are taken again on {host} (the backup of tag {tag} "
                     f"was not found on storage {b[1]})")  # fmt: skip
    if notes:
        out["note"] = "; ".join(notes)
    return Result(0, out)


def breaker_resume(store: Store, cfg: Config, now: datetime, who: Who, via: str | None) -> Result:
    flag = nh.breaker(store, cfg, now)
    if flag is None:
        return Result(2, "breaker is not tripped")
    store.ledger_append(nh.RESUME, None, _payload(who, via))
    return Result(0, {"resumed": True, "was": flag_json(flag)})
