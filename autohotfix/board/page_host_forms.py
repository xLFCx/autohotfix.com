# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The onboarding forms of one host's page (launch review B8; decision 0068 as amended
2026-12-05): its units' pickup, precheck and health; its reboot policy and window, and the Reboot
button; the watch toggle (0058); the Revert button of each snapshot it can be reverted to (0027).

Rendering only: `_act_onboard` (`unit_set`, `reboot_policy`, `watch_set`) and `_act_hostrun`
(`reboot_now`, `revert`) are the actions. Every form is a plain POST with the CSRF token and the
required who/why (0069 r3): no script (the CSP has no script-src). Machine fields go through
`attr`; configured text (a command, a URL) is shown through `html.Free`, so it is redacted like
every value of a page, and is never put back into an input (the person types a new value; empty
keeps the configured one). The Reboot and Revert buttons need the serve flags (they use the
board's keys), as the import form.
"""

from __future__ import annotations

from autohotfix.board import html
from autohotfix.board._act_onboard import PICKUPS, REBOOTS, WATCH_TEXT
from autohotfix.board.html import Free, attr, esc

_TXT = 'type="text" maxlength="{}" autocomplete="off"'
REBOOT_NOW = (
    "Reboot runs `autohotfix reboot` for this host: it reboots only when something asks for it "
    "(a kernel, a library), inside its reboot window unless you choose otherwise, with the safety "
    "net and every check of a planned reboot."
)
REVERT_TEXT = (
    "Reverting rolls the guest back to this snapshot: everything written on {host} since {at} is "
    "lost. The host is then held until a person releases the hold."
)


def _form(name: str, hidden: dict[str, str], inputs: str, label: str, csrf: str, back: str) -> str:
    """One `POST /act/<name>` form: hidden machine fields, the inputs, who/why, one button."""
    fields = {**hidden, "csrf": csrf, "back": back}
    h = "".join(
        f'<input type="hidden" name="{attr(k)}" value="{attr(v)}">' for k, v in fields.items()
    )
    return (
        f'<form class="act" method="post" action="/act/{attr(name)}">{h}{inputs} '
        f'{html.WHO_INPUTS}<button type="submit">{esc(label)}</button></form>'
    )


def _select(name: str, choices: tuple[str, ...], label: str) -> str:
    opts = "".join(f'<option value="{attr(c)}">{esc(c)}</option>' for c in choices)
    return f'<label>{esc(label)} <select name="{attr(name)}">{opts}</select></label> '


def _text(name: str, label: str, limit: int = 200, placeholder: str = "") -> str:
    ph = f' placeholder="{attr(placeholder)}"' if placeholder else ""
    return f'<label>{esc(label)} <input name="{attr(name)}" {_TXT.format(limit)}{ph}></label> '


def _pickup(u) -> str:
    k = u.pickup
    if k.kind == "graceful":
        return f"graceful:{k.cmd}"
    return f"drain:{k.secs}" if k.kind == "drain" else k.kind


def units(host, csrf: str, back: str) -> str:
    """Each configured unit with its pickup, precheck and health, and its form (B8 point 1)."""
    out = "<h2>Units</h2>"
    if not host.units:
        return out + "<p>none configured (inventory proposes the units it finds)</p>"
    rows = [
        [u.name, Free(_pickup(u)), Free(u.precheck or "none: a restart or drain is refused"),
         Free(", ".join(f"{h.url} -> {h.expect}" for h in u.health) or "none")]
        for u in host.units
    ]  # fmt: skip
    out += html.table(["unit", "pickup", "precheck", "health"], rows)
    out += (
        "<p>Pickup: restart, reload, drain (seconds), graceful (a command) or never. A restart or "
        "drain needs a precheck: a command that exits 0 only when the new code can start. Empty "
        "fields keep the configured value. Each change is a proposal: approve it on "
        '<a href="/proposals">Proposals</a>.</p>'
    )
    for u in host.units:
        inputs = (
            f"<strong>{esc(u.name)}</strong> "
            + _select("how", PICKUPS, "pickup")
            + _text("how_arg", "seconds or command", 500)
            + _text("check_cmd", "precheck", 1000)
            + _text("health_url", "health URL", 500)
            + _text("health_expect", "expect status", 3, "200")
            + _select("health_clear", ("no", "yes"), "remove the health check")
        )
        out += _form("unit_set", {"host": host.id, "unit": u.name}, inputs, "Propose", csrf,
                     back)  # fmt: skip
    return out


def _wins(spans) -> str:
    return ", ".join(f"{a}-{b}" for a, b in spans) or "none (never inside the window)"


def reboot(host, csrf: str, back: str, can_run: bool) -> str:
    """The reboot policy and window form (B8 point 2) and, with the serve flags, the button."""
    out = (
        f"<h2>Reboot</h2><p>reboot: {esc(host.reboot)} (allowed: the nightly phase reboots in "
        "the window; ask: only the Reboot button; never: no reboot). Reboot window: "
        f"{esc(_wins(host.windows.reboot))} ({esc(host.windows.tz)}).</p>"
    )
    inputs = _select("reboot", REBOOTS, "reboot") + _text(
        "reboot_window", "reboot window", 200, "02:00-04:00, or none"
    )
    out += _form("reboot_policy", {"host": host.id}, inputs, "Propose", csrf, back)
    if not can_run:
        return (
            out + "<p>The Reboot button needs the board's credential forms (its HTTPS front).</p>"
        )
    if not host.approved or host.reboot == "never":
        why = "is not approved" if not host.approved else "has reboot: never"
        return out + f"<p>No Reboot button: this host {esc(why)}.</p>"
    out += f"<p>{esc(REBOOT_NOW)}</p>"
    inputs = _select("outside", ("no", "yes"), "outside the reboot window")
    return out + _form("reboot_now", {"host": host.id}, inputs, "Reboot now", csrf, back)


def watch(host, csrf: str, back: str) -> str:
    """The `low_risk_during_watch` toggle (B8 point 5, decision 0058)."""
    on = host.low_risk_during_watch
    flip = "off" if on else "on"
    form = html.action_form(
        "watch_set", {"host": host.id, "watch": flip}, f"Turn {flip} (adds a proposal)", csrf,
        back,
    )  # fmt: skip
    return (
        f"<h2>Changes during the watch</h2><p>low_risk_during_watch: {'on' if on else 'off'}. "
        f"{esc(WATCH_TEXT)}</p>{form}"
    )


def snapshots(host, snaps: list[tuple[str, str]], csrf: str, back: str, can_run: bool) -> str:
    """Each snapshot `revert show` accepts, what reverting loses, and its button (0027)."""
    out = "<h2>Snapshots</h2>"
    if not snaps:
        return out + "<p>no snapshot of this host can be reverted to</p>"
    for ref, at in snaps:
        out += f"<p><code>{esc(ref)}</code>: {esc(REVERT_TEXT.format(host=host.id, at=at))}</p>"
        if not can_run:
            continue
        inputs = _text("confirm", "type the snapshot name to confirm", 200) + _select(
            "unreachable", ("no", "yes"), "the host does not answer over SSH"
        )
        out += _form("revert", {"host": host.id, "snapshot": ref}, inputs, "Revert", csrf, back)
    if not can_run:
        out += "<p>The Revert button needs the board's credential forms (its HTTPS front).</p>"
    return out


def revertable(store, cfg, host) -> list[tuple[str, str]]:
    """(ref, taken at) of every snapshot `revert show` would accept for `host`."""
    from autohotfix import _cli_revert
    from autohotfix.engine._run_net import SAFETY_NET

    refs: list[str] = []
    for r in store.ledger(host.id, kinds=(SAFETY_NET,)):
        p = r.payload if isinstance(r.payload, dict) else {}
        ref = p.get("ref")
        if p.get("kind") == "snapshot" and isinstance(ref, str) and ref not in refs:
            refs.append(ref)
    out = []
    for ref in refs:
        try:
            _, at = _cli_revert._select(store, cfg, host, ref)
        except _cli_revert.Refused:
            continue
        out.append((ref, at))
    return out
