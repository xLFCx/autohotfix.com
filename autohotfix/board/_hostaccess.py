# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host access on the board (launch review B3 / r6; decisions 0068, 0072, 0073 as amended
2026-12-05): the Home banner and the Setup "Host access" section.

- `banner` (Home): the hosts whose key line allows only an address this appliance no longer
  has (`importer.access.mismatched`), by host id, and where the recovery is. No address (0068
  r7). When this machine's addresses or the ledger cannot be read it says "cannot tell" instead
  of saying nothing (0021); the rest of Home renders as usual.
- `section` (Setup, the one page that shows this environment's own addresses as they are, 0072):
  per configured host its address, the address its key allows, its pinned host key types and
  its state; per cut-off host the exact line to paste by hand (`access.paste_line`, one per
  current address); the Re-key form (`POST /act/rekey`) and one "Forget host key for <addr>"
  form (`POST /act/forget_host_key`) per pinned address. The forms only with the serve flags
  (`ImportCfg`), and only unmasked, like the import form.
"""

from __future__ import annotations

from collections.abc import Callable

from autohotfix.board import html
from autohotfix.board._act_rekey import CONFIRM
from autohotfix.board.html import attr, esc
from autohotfix.config.addr import canonical
from autohotfix.importer import access, known_hosts
from autohotfix.importer.keys import IMPORT_ID_RE
from autohotfix.state import discovered

RECOVERY = (
    "Recovery: on Setup, Host access, re-key each host with its login, or paste the line shown "
    "there into the host's authorized_keys."
)
KEEP = (
    "Keep the appliance's address fixed (a DHCP reservation, or a static address) so this does "
    "not happen again."
)


OWN_TTL_S = 10.0  # fix round 1, M5: Home and Setup read `ip` at most once per 10 s


def own(ctx) -> frozenset[str]:
    """This machine's addresses now (a test injects `ctx.own_addresses`), cached `OWN_TTL_S`
    per board on `ctx.own_cache`; a failed read is never cached."""
    if ctx.own_addresses is not None:
        return frozenset(ctx.own_addresses())
    now = ctx.monotonic()
    if ctx.own_cache and 0 <= now - ctx.own_cache[0] < OWN_TTL_S:
        return ctx.own_cache[1]
    got = access.own_addresses(ctx.make_localrunner())
    ctx.own_cache[:] = [now, got]
    return got


def _mismatched(ctx, store, cfg) -> tuple[list[access.Mismatch] | None, frozenset[str], str]:
    """(the cut-off hosts or None, this machine's addresses, the cannot-tell reason)."""
    try:
        rows = access.recorded(store)
        if not any(h.id in rows for h in cfg.hosts):  # nothing imported: no address read at all
            return [], frozenset(), ""
        mine = own(ctx)
        return access.mismatched(cfg, store, mine), mine, ""
    except access.CannotRead as e:
        return None, frozenset(), str(e)
    except Exception as e:  # noqa: BLE001 - the type only (0068 r7)
        return None, frozenset(), f"the import records cannot be read ({type(e).__name__})"


def banner(ctx, store, cfg) -> str:
    """The Home banner: '' when every imported host still accepts the appliance's key."""
    ms, _, why = _mismatched(ctx, store, cfg)
    if ms is None:
        text = f"Cannot tell whether every imported host still accepts the appliance's key: {why}"
        return f'<p class="notice" role="alert">{esc(text)}</p>'
    if not ms:
        return ""
    ids = ", ".join(m.host for m in ms)
    text = (
        "The appliance's address changed since these hosts were imported, so they refuse its key "
        f"and nothing runs on them: {ids}."
    )
    return (
        f'<p class="notice" role="alert">{esc(text)} {esc(RECOVERY)} <a href="/setup">Setup</a></p>'
    )


def _pins(ctx, addr: str) -> list[str] | None:
    """The key types pinned for ``addr``; None when unreadable or without the serve flags."""
    if ctx.importer is None:
        return None
    try:
        return [ln.split(" ")[1] for ln in known_hosts.pinned(ctx.importer.known_hosts, addr)]
    except Exception:  # noqa: BLE001 - an unreadable file or a non-IP address: "cannot tell"
        return None


def _forget_form(addr: str, csrf: str, show) -> str:
    return (
        '<form class="act" method="post" action="/act/forget_host_key">'
        f'<input type="hidden" name="addr" value="{attr(addr)}">'
        f'<input type="hidden" name="csrf" value="{attr(csrf)}">'
        '<input type="hidden" name="back" value="/setup">'
        f"{html.WHO_INPUTS}"
        f'<button type="submit">{esc(show(f"Forget host key for {addr}"))}</button></form>'
    )


def _fp_choices(store, h, show) -> str:
    """Fingerprint radios for a host with no pinned key (after a Forget host key)."""
    row = discovered.get(store, h.addr)
    keys = row.host_keys if row is not None else ()
    if not keys:
        return (f" {esc(h.id)}: no host key is pinned and discovery recorded none: run a scan "
                "on Setup first")  # fmt: skip
    radios = "".join(
        f'<label><input type="radio" name="fp" value="{attr(k.sha256)}"> {esc(k.type)} '
        f"{esc(show(k.sha256))}</label> "
        for k in keys
    )
    return f" {esc(h.id)}: choose the host key you expect: {radios}"


def _rekey_form(store, hosts: list, pins: dict, csrf: str, show) -> str:
    if not hosts:
        return ""
    radios = "".join(
        f'<li><label><input type="radio" name="host" value="{attr(h.id)}" required> '
        f"{esc(h.id)} ({esc(show(h.addr))})</label>"
        + ("" if pins.get(h.addr) else _fp_choices(store, h, show))
        + "</li>"
        for h in hosts
    )
    return (
        "<h3>Re-key a host</h3>"
        "<p>Logs in once with the host's login (the configured user), replaces that host's own "
        "authorized_keys line commented autohotfix-&lt;id&gt; with the same key for the "
        "appliance's current address, proves the new line with a fresh login, and only then "
        "removes the old line. No other line is touched. A host with no such line (a rebuilt "
        "host) gets its line installed only when its host key was forgotten and you choose the "
        "new fingerprint here.</p>"
        '<form class="act" method="post" action="/act/rekey">'
        f'<input type="hidden" name="csrf" value="{attr(csrf)}">'
        '<input type="hidden" name="back" value="/setup">'
        f"<ul>{radios}</ul>"
        '<p><label>password <input name="password" type="password" autocomplete="off"></label>'
        '</p><p><label>or private key <textarea name="key" rows="6" cols="60" '
        'autocomplete="off"></textarea></label></p>'
        '<p><label><input type="checkbox" name="confirm" value="yes" required> '
        f"{esc(CONFIRM)}</label></p>"
        f"<p>{html.WHO_INPUTS}</p>"
        '<button type="submit">Re-key</button></form>'
    )


def _paste(ctx, h, r, st: str, mine: frozenset[str], show) -> str:
    """The exact line(s) to put in ``h``'s authorized_keys by hand (I3: every imported host).
    Cut off: one per address this appliance has now. Otherwise: the address its line allows
    now (through NAT, the address the host sees)."""
    if ctx.importer is None or r is None:
        return ""
    addrs = sorted(mine) if st == "cut" else [r.payload["from_addr"]]
    lines = [ln for a in addrs if (ln := access.paste_line(ctx.importer.keys_dir, h.id, a))]
    if not lines:
        return f"<p>{esc(h.id)}: the appliance has no usable key file for this host.</p>"
    shown = "".join(f"<pre>{esc(show(ln))}</pre>" for ln in lines)
    more = " (one line; more than one is shown when the appliance has more than one address, " \
           "pick the one the host sees)" if len(lines) > 1 else ""  # fmt: skip
    return (
        f"<p>{esc(h.id)}: if you cannot re-key it here, its line in "
        f"~{esc(h.ssh_user)}/.ssh/authorized_keys on {esc(show(h.addr))} is, in place of the line "
        f"commented autohotfix-{esc(h.id)}{more}:</p>{shown}"
    )


def section(ctx, store, cfg, masked: bool, csrf: str, show: Callable[[str], object]) -> str:
    """The Setup "Host access" section. ``show`` is /setup's own way to show an address as it is
    (0072 r3). '' with no config version, and when there is nothing to show or do: no host cut
    off and no serve flags (so a page without the flags keeps its bytes)."""
    if cfg is None:
        return ""
    ms, mine, why = _mismatched(ctx, store, cfg)
    if ctx.importer is None and ms == []:
        return ""
    out = "<h2>Host access</h2>"
    if masked:
        return out + "<p>unmask to see host access</p>"
    cut = {m.host: m for m in ms or ()}
    try:
        rows_by_id = access.recorded(store)
    except Exception:  # noqa: BLE001 - `why` already says cannot tell
        rows_by_id = {}
    if ms is None:
        out += f'<p class="cannot-tell">cannot tell: {esc(why)}</p>'
    else:
        now = ", ".join(sorted(mine)) or "none"
        out += (
            "<p>Each imported host accepts the appliance's key only from the address it had at "
            f"import. This appliance now has: {esc(show(now))}. {esc(KEEP)}</p>"
        )
    pins = {h.addr: _pins(ctx, canonical(h.addr)) for h in cfg.hosts}
    rows, pastes = [], []
    for h in cfg.hosts:
        r = rows_by_id.get(h.id)
        allows = r.payload.get("from_addr") if r is not None else None
        p = pins[h.addr]
        st = access.state(r, mine) if r is not None and ms is not None else ""
        state = (
            "address changed: re-key" if h.id in cut
            else "-" if r is None
            else "through NAT: not checked" if access.nat(r)
            else "cannot tell" if ms is None
            else "ok"
        )  # fmt: skip
        pastes.append(_paste(ctx, h, r, "cut" if h.id in cut else st, mine, show))
        rows.append([
            h.id, show(h.addr), show(allows) if isinstance(allows, str) else "-",
            "-" if ctx.importer is None else "cannot tell" if p is None
            else (", ".join(p) or "none (forgotten)"), state,
        ])  # fmt: skip
    out += html.table(["host", "address", "key allows", "host key pinned", "access"], rows)
    out += "".join(pastes)
    if ctx.importer is None:
        return out
    imported = [h for h in cfg.hosts if IMPORT_ID_RE.fullmatch(h.id)]
    out += _rekey_form(store, imported, pins, csrf, show)
    forgets = [canonical(a) for a in dict.fromkeys(h.addr for h in cfg.hosts) if pins.get(a)]
    if forgets:
        out += (
            "<h3>Forget a host key</h3><p>When a host was rebuilt its SSH host key changed and "
            "runs refuse it. Forget the old key, then re-key the host: the form shows the new "
            "fingerprint to confirm, and that key is pinned.</p>"
            + "".join(_forget_form(a, csrf, show) for a in forgets)
        )
    return out
