# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Alert channels section of /setup (launch review B8; decisions 0062, 0072 as amended
2026-12-05): rendering only. `POST /act/notify_set` (add or replace, with the secret),
`/act/notify_remove` and `/act/notify_test` are the actions.

Each configured channel shows its name, kind and whether its secret file is stored, missing or
not needed: never its target address, never its secret. The add form carries no value of a
configured channel; its secret input never has a `value` attribute, in any state (as 0074 r4).
The whole section is shown only with the serve flags (the credential forms, 0077 r5) and a
config version, like the hypervisor form: /setup without them is unchanged.
"""

from __future__ import annotations

from autohotfix.board import html
from autohotfix.board._act_notify import _USES
from autohotfix.board._hv_secret import notify_secret_file
from autohotfix.board.html import attr, esc
from autohotfix.config.notify import secret_needed

_BOX = 'type="text" maxlength="{}" autocomplete="off"'
HELP = (
    "Fill the fields of the kind you choose and leave the others empty: ntfy uses URL, topic, "
    "auth and the pin; webhook uses URL, auth and the pin; email uses SMTP host, port, TLS, user, "
    "from and to. The secret (the ntfy or webhook token with auth yes, the SMTP password with a "
    "user) is stored in the secrets directory and never shown again; leave it empty to keep the "
    "stored one. The same name replaces that channel. The channel is a proposal: approve it on "
    "Proposals."
)


def _secret_state(ctx, ch) -> str:
    if not secret_needed(ch):
        return "not needed"
    try:
        return "stored" if notify_secret_file(ctx.secrets_dir, ch.name).is_file() else "missing"
    except Exception:  # noqa: BLE001 - cannot tell: say so
        return "cannot tell"


def _hidden(csrf: str, **extra: str) -> str:
    fields = {"csrf": csrf, "back": "/setup", **extra}
    return "".join(
        f'<input type="hidden" name="{attr(k)}" value="{attr(v)}">' for k, v in fields.items()
    )


def _text(name: str, label: str, limit: int = 200) -> str:
    return f'<label>{esc(label)} <input name="{attr(name)}" {_BOX.format(limit)}></label> '


def _select(name: str, choices: tuple[str, ...], label: str) -> str:
    opts = "".join(f'<option value="{attr(c)}">{esc(c)}</option>' for c in choices)
    return f'<label>{esc(label)} <select name="{attr(name)}">{opts}</select></label> '


def add_form(csrf: str) -> str:
    return (
        "<h3>Add or replace a channel</h3>"
        f"<p>{esc(HELP)}</p>"
        f'<form class="act" method="post" action="/act/notify_set">{_hidden(csrf)}'
        f"<p>{_text('name', 'name', 64)}{_select('kind', tuple(_USES), 'kind')}</p>"
        f"<p>{_text('url', 'URL', 500)}{_text('topic', 'topic', 64)}"
        f"{_select('auth', ('no', 'yes'), 'auth')}{_text('tls_fingerprint', 'pin (SHA-256)')}</p>"
        f"<p>{_text('smtp_host', 'SMTP host', 253)}{_text('port', 'port', 5)}"
        f"{_select('tls', ('starttls', 'tls', 'none'), 'TLS')}{_text('user', 'user')}"
        f"{_text('from', 'from')}{_text('to', 'to (comma-separated)', 1000)}</p>"
        '<p><label>secret <input name="secret" type="password" autocomplete="off" '
        'maxlength="512"></label></p>'
        f"<p>{html.WHO_INPUTS}</p>"
        '<button type="submit">Propose the channel</button></form>'
    )


def section(ctx, cfg, csrf: str) -> str:
    if cfg is None or ctx.importer is None:
        return ""
    out = "<h2>Alert channels</h2>"
    chans = cfg.global_.notify
    if not chans:
        out += "<p>none configured: nothing alerts anyone (decision 0061)</p>"
    else:
        rows = [[ch.name, type(ch).__name__.lower(), _secret_state(ctx, ch)] for ch in chans]
        out += html.table(["channel", "kind", "secret"], rows)
        for ch in chans:
            out += html.action_form(
                "notify_test", {"channel": ch.name}, f"Send a test alert on {ch.name}", csrf,
                "/setup",
            )  # fmt: skip
            out += html.action_form(
                "notify_remove", {"channel": ch.name}, f"Remove {ch.name} (adds a proposal)",
                csrf, "/setup",
            )  # fmt: skip
    return out + add_form(csrf)
