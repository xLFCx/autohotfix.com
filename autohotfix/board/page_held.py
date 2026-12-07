# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Held upstream section (decision 0081 r3) of Home and of a host's page, and the package
hold forms (0081 r4): a Hold form on an update row, a Release form on each package hold, and
a Release form on each bad release (decision 0082). Home lists every open bad release; a host
page lists those that hold a row of the host, or that the host rolled back.

The groups come from `views.held.groups`. An unreadable package-hold or bad-release store makes the section
say it cannot tell (0021), never "nothing held upstream", and no Hold or Release form is
offered. A host whose apt mode is watch gets no apt Hold form (unattended-upgrades installs its
apt updates), and its apt package holds carry a note saying so. Every value goes through
`html.esc` / `html.free` (0068 r7), every form field through `html.attr`; no script.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from autohotfix import _commands
from autohotfix._ids import HOST_ID_RE
from autohotfix.board import html, page_apt
from autohotfix.board.html import esc
from autohotfix.config.model import Config
from autohotfix.state import bad_releases as br
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.pkg_holds import APT_TREE, PACKAGE_RE, Key, PkgHold, open_pkg_holds
from autohotfix.state.seen import first_seen
from autohotfix.state.store import Store
from autohotfix.views import held

WATCH_NOTE = "has no effect while unattended-upgrades installs apt updates on this host"
_TREE_RE = re.compile(r"\A/[^\x00-\x1f\x7f]{0,4095}\Z")  # as board/_act.py posts it
HEAD = ("Held by", "Package", "Hosts / trees", "Held at → available", "Since", "Clears")


@dataclass(frozen=True)
class Data:
    holds: dict[Key, PkgHold] | None  # None: the package-hold store cannot be read (0021)
    unreadable: str
    seen: dict
    apt: dict  # host id -> page_apt.AptView | None | page_apt.UNREADABLE
    trees: dict[str, frozenset[str]]  # host id -> its configured tree paths
    kinds: dict[tuple[str, str], str]  # (host id, tree path) -> the tree's kind
    bad: dict[br.Key, br.BadRelease] | None = None  # None: cannot be read (0021, 0082)
    host: str | None = None  # the host page's host; None on Home


def load(cfg: Config, store: Store, now: datetime, host: str | None = None) -> Data:
    """The section's sources, read once inside the page's guarded read. Only the package
    holds are caught here: the other reads fail the page as before."""
    hosts = [h for h in cfg.hosts if host in (None, h.id)]
    try:
        holds: dict[Key, PkgHold] | None = {
            k: v for k, v in open_pkg_holds(store, now).items() if host in (None, k[0])
        }
        bad = ""
    except ControlUnreadable as e:
        holds, bad = None, f"package holds unreadable: ledger row {e.row_id}"
    try:  # decision 0082: fleet-wide; `groups` keeps the ones this page shows
        bads: dict[br.Key, br.BadRelease] | None = br.open_bad_releases(store)
    except ControlUnreadable as e:
        bads = None
        bad = bad or f"bad releases unreadable: ledger row {e.row_id}"
    seen: dict = {}
    for h in hosts:
        seen |= first_seen(store, h.id)
    return Data(
        holds,
        bad,
        seen,
        {h.id: page_apt.view_or_unreadable(store, h.id) for h in cfg.hosts},
        {h.id: frozenset(t.path for t in h.trees) for h in cfg.hosts},
        {(h.id, t.path): t.kind for h in cfg.hosts for t in h.trees},
        bads,
        host,
    )


def _plain(v: object) -> bool:
    """Redaction leaves the value as it is (0068 r7): else the form would post another value."""
    return esc(v) == html.attr(v)


def _apt_watch(d: Data, host: str) -> bool:
    v = d.apt.get(host)
    return isinstance(v, page_apt.AptView) and v.watch is True


def _apt_installs(d: Data, host: str) -> bool:
    """autohotfix installs this host's apt updates (a read outcome, mode not watch)."""
    v = d.apt.get(host)
    return isinstance(v, page_apt.AptView) and v.watch is False


def _release_ok(h: PkgHold) -> bool:
    """A Release form posts fields the action accepts (`_act` checks the same shapes). The
    tree or host need not be configured any more (final review M3): the action releases the
    exact open package hold of a scope that left the config."""
    return (
        HOST_ID_RE.fullmatch(h.host) is not None
        and (h.tree == APT_TREE or _TREE_RE.fullmatch(h.tree) is not None)
        and PACKAGE_RE.fullmatch(h.package) is not None
        and all(_plain(v) for v in (h.host, h.tree, h.package))
    )


def _scope_ok(d: Data, host: str, tree: str, name: str) -> bool:
    return (
        host in d.trees
        and (tree in d.trees[host] or tree == APT_TREE)
        and isinstance(name, str)
        and PACKAGE_RE.fullmatch(name) is not None
        and all(_plain(v) for v in (host, tree, name))
    )


@dataclass(frozen=True)
class Forms:
    """The package hold forms of one page; None where the holds cannot be read."""

    data: Data
    csrf: str
    back: str

    def hold(self, r: dict) -> str:
        """The Hold form of an update row, or "" where none is offered."""
        host, tree, name = r.get("host"), r.get("tree"), r.get("name")
        if not (isinstance(host, str) and isinstance(tree, str) and isinstance(name, str)):
            return ""
        if not _scope_ok(self.data, host, tree, name):
            return ""
        if tree == APT_TREE and not _apt_installs(self.data, host):
            return ""
        fields = {"host": host, "tree": tree, "name": name}
        return f"<code>{esc(_commands.pkg_hold_set(host, tree, name))}</code>" + html.action_form(
            "pkg_hold_set", fields, "Package hold", self.csrf, self.back, hold_choice=True
        )

    def release_bad(self, b: br.BadRelease) -> str:
        """The Release form of a bad release (decision 0082), with its CLI command."""
        cmd = f"<code>{esc(_commands.bad_release_release(b.kind, b.package, b.version))}</code>"
        ok = (
            b.kind in br.LANES
            and PACKAGE_RE.fullmatch(b.package) is not None
            and br.VERSION_RE.fullmatch(b.version) is not None
            and all(_plain(v) for v in (b.package, b.version))
        )
        if not ok:
            return cmd
        fields = {"kind": b.kind, "name": b.package, "version": b.version}
        return cmd + html.action_form(
            "bad_release_release", fields, "Release bad release", self.csrf, self.back
        )

    def release(self, h: PkgHold) -> str:
        cmd = f"<code>{esc(_commands.pkg_hold_release(h.host, h.tree, h.package))}</code>"
        if not _release_ok(h):
            return cmd
        fields = {"host": h.host, "tree": h.tree, "name": h.package}
        return cmd + html.action_form(
            "pkg_hold_release", fields, "Release package hold", self.csrf, self.back
        )


def forms(d: Data, csrf: str, back: str) -> Forms | None:
    return None if d.holds is None or d.bad is None else Forms(d, csrf, back)


def _where(g: held.Group) -> str:
    pairs = {(r["host"], r["tree"]) for r in g.rows} | {(h.host, h.tree) for h in g.holds}
    return "; ".join(f"{h} {t}" for h, t in sorted(pairs))


def _versions(g: held.Group) -> str:
    out = []
    for r in g.rows:
        at = f"{r['name']} {r.get('installed') or '?'}"
        target = r.get("target")
        out.append(at if g.kind == "vulnerable" or not target else f"{at} → {target}")
    return "; ".join(out)


def _row(g: held.Group, d: Data, f: Forms | None) -> str:
    # the ids of a vulnerable group, fixable or not: a package hold or a pin never hides one
    by = html.free(f"{g.blocker} ({', '.join(g.vulns)})" if g.vulns else g.blocker)
    for h in g.holds:
        if h.tree == APT_TREE and _apt_watch(d, h.host):
            by += f'<br><span class="note">{esc(WATCH_NOTE)}</span>'
    clears = esc(g.clears)
    if f is not None:
        # each Release on its own line: inline, the command ran on from "…, or Release"
        clears += "".join(f'<div class="release">{f.release(h)}</div>' for h in g.holds)
        clears += "".join(f'<div class="release">{f.release_bad(b)}</div>' for b in g.bads)
    cls = ' class="held-vuln"' if held.vulnerable_group(g) else ""
    cells = [by, esc(g.package), esc(_where(g)), esc(_versions(g)), esc(g.since or ""), clears]
    return f"<tr{cls}>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>"


def section(rows: list[dict], d: Data, f: Forms | None) -> str:
    """`<h2>Held upstream</h2>` and its body for `rows` (any statuses; the held_upstream ones
    are shown)."""
    title = "<h2>Held upstream</h2>"
    if d.holds is None or d.bad is None:
        return f'{title}<p class="cannot-tell">cannot tell: {esc(d.unreadable)}</p>'
    keep = (lambda b: True) if d.host is None else (lambda b: b.host == d.host)
    got = held.groups(rows, d.holds, d.seen, d.kinds, d.bad, keep)
    if not got:
        return f"{title}<p>nothing held upstream</p>"
    n_rows = sum(len(g.rows) for g in got)
    line = esc(f"{len(got)} blocker(s) hold back {n_rows} update(s)")
    head = "".join(f"<th>{esc(h)}</th>" for h in HEAD)
    body = "".join(_row(g, d, f) for g in got)
    return (
        f'{title}<p>{line}</p><table class="held"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table>"
    )
