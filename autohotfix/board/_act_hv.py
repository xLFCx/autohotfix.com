# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/hv_cert` and `POST /act/hv_add` (decision 0074 r2, r4-r9, r12).

`hv_cert` reads a hypervisor's certificate for confirmation. `hv_add` checks a Proxmox token over
the connection pinned to that certificate, writes the 0600 token file and a `hypervisors[<id>]`
proposal, and writes one ledger row.

`hv_cert`:

The app has already checked the Host, the Origin, the session, the serve flags, the config
version, the CSRF token and the certificate lock (taken without blocking, 0074 r8). Here:

- an empty `url` clears the session's pending certificate (303, no message);
- a `url` that is not a literal `https://<host>[:port]` is HTTP 400 naming `url`, no connection,
  the pending certificate unchanged;
- otherwise the certificate is read (no request is sent, 0074 r2) and its SHA-256 is kept for
  this session only. Any read failure is one fixed address-free message, pending unchanged.
"""

from __future__ import annotations

import hmac
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from types import SimpleNamespace

from autohotfix import actions
from autohotfix._actions_proposals import person_propose
from autohotfix._ids import HOST_ID_RE
from autohotfix.board import _act, _redact, html
from autohotfix.board._hv_roles import role_names, role_text
from autohotfix.board._hv_secret import (
    SecretsDirProblem,
    check_secrets_dir,
    remove_token,
    write_token,
)
from autohotfix.board._import_body import ImportForm
from autohotfix.board._reasons import _state_reason
from autohotfix.board.app import BOARD_BUSY_TIMEOUT, _live_or_none, _redirect, _Resp
from autohotfix.config import _validate
from autohotfix.config._hypervisors import _TOKEN_ID_RE, _conn, _fingerprint, _https_origin
from autohotfix.config.model import HypervisorConn
from autohotfix.hypervisor import cert
from autohotfix.hypervisor.base import HvFailed
from autohotfix.hypervisor.pve_probe import MAX_NODES, ProbeFailed, ProbeResult, probe
from autohotfix.state.check import check_state
from autohotfix.state.readonly import open_read_only

BACK = "/setup"
CERT_FAILED = "could not read a certificate from that URL"
CERT_BUSY = "a certificate read is already running"
HV_MAX_BODY = 4096  # bytes: the hv_add body limit (0074 r4)
SECRET_MAX = 256  # bytes, each 0x21-0x7E (0074 r4)
FP_DIFFERS = "differs from the certificate read: read it again"  # 0074 r4
NO_STORAGES = "; the token sees no storages: check Datastore.Audit"  # 0074 r4
NODES_CUT = f"; first {MAX_NODES} nodes listed"  # 0074 r4
ADDED, FAILED = "hypervisor_added", "hypervisor_add_failed"  # the ledger rows (0074 r9)
ID_TAKEN = "the id was taken while the token was checked"  # 0074 r5: the re-check
_BLANK = b" \t\r\n\x0b\x0c"  # the surrounding ASCII whitespace stripped from the secret


def _log(text: str) -> None:
    sys.stderr.write(f"board: {text}\n")


def free(ctx, msg: str) -> str:
    """A message through the free-text redactor (0068 r7)."""
    return _redact.paths_only(ctx).free(msg)


def handle_cert(ctx, session, form: dict[str, str]) -> _Resp:
    """One `POST /act/hv_cert` after the app's gates (0074 r2, r8)."""
    url = form.get("url")
    if url == "":
        ctx.sessions.clear_pending_cert(session.token)
        return _redirect(BACK)
    try:
        if url is None:
            raise _validate.Failure("url", "missing")
        _https_origin(url, "url")
    except _validate.Failure:
        _log("hv_cert bad request")
        return _Resp(400, html.page("Bad request", "<p>bad request: url</p>", session.csrf))
    try:
        fp = cert.read_fingerprint(url, ctx.hv_connect)
    except HvFailed:
        _log("hv_cert failed")
        ctx.sessions.say(session.token, free(ctx, CERT_FAILED))
        return _redirect(BACK)
    ctx.sessions.set_pending_cert(session.token, url, fp)
    _log("hv_cert read")
    return _redirect(BACK)


# --- POST /act/hv_add (0074 r4-r9, r12) -------------------------------------------------------


class _Bad(Exception):
    """A malformed request: HTTP 400 naming the field (a fixed text, never a value)."""


class _CannotTell(Exception):
    """A source the step needs cannot be read: 303 with "cannot tell", nothing written."""


@dataclass(frozen=True)
class _Add:
    """The checked fields of one `hv_add` (the secret stays in the form's bytearray)."""

    conn: HypervisorConn
    value: dict
    by: str
    reason: str
    free: Callable[[str], str]  # the free-text redactor of this request (0068 r7)


def _one(fields: dict[str, list[str]], name: str) -> str:
    v = fields.get(name, [])
    if len(v) != 1:
        raise _Bad(name)
    return v[0]


def _strip_secret(form: ImportForm) -> bytearray:
    """The secret with its surrounding ASCII whitespace stripped IN PLACE (controller ruling 1):
    the kept bytes are copied by index into a new bytearray of the exact length, the old one
    is zeroed at its own length and the form then holds the new one (so the router's wipe
    reaches it). No ``bytes`` or ``str`` copy is made. A missing field is _Bad("secret")."""
    old = form.secrets.get("secret")
    if old is None:
        raise _Bad("secret")
    lo, hi = 0, len(old)
    while lo < hi and old[lo] in _BLANK:
        lo += 1
    while hi > lo and old[hi - 1] in _BLANK:
        hi -= 1
    if lo == 0 and hi == len(old):
        return old
    new = bytearray(hi - lo)
    for i in range(hi - lo):
        new[i] = old[lo + i]
    form.secrets["secret"] = new
    old[:] = bytes(len(old))  # same length: overwritten in place, never reallocated
    return new


def _check_fields(ctx, session, form: ImportForm) -> tuple[str, bytes, str, str, str, str]:
    """(url, fp, id, token_id, by, reason); _Bad on the first bad field. Reads nothing but
    the session's pending certificate and an lstat of the secrets dir (0074 r4, r12)."""
    f = form.fields
    url = _one(f, "url")
    try:
        _https_origin(url, "url")
    except _validate.Failure:
        raise _Bad("url") from None
    pending = ctx.sessions.pending_cert(session.token)
    if pending is None or not hmac.compare_digest(pending[0].encode(), url.encode()):
        raise _Bad("url")
    fp = pending[1]
    if len(f.get("fingerprint", [])) > 1:
        raise _Bad("fingerprint")
    ok, pasted = f.get("fp_ok", []), [v.strip() for v in f.get("fingerprint", [])]
    pasted = [v for v in pasted if v]
    if len(ok) + len(pasted) != 1:
        raise _Bad("fp_ok")
    if ok and ok != ["yes"]:
        raise _Bad("fp_ok")
    if ok:  # 0074 r4: fp_ok confirms the fingerprint the page showed, and only that one
        shown = f.get("fp_shown", [])
        try:
            if len(shown) != 1:
                raise _validate.Failure("fp_shown", "missing")
            seen = _fingerprint(shown[0].strip(), "fp_shown")
        except _validate.Failure:
            raise _Bad(f"fingerprint: {FP_DIFFERS}") from None
        if not hmac.compare_digest(seen, fp):
            raise _Bad(f"fingerprint: {FP_DIFFERS}")
    if pasted:
        try:
            got = _fingerprint(pasted[0], "fingerprint")
        except _validate.Failure:
            raise _Bad("fingerprint") from None
        if not hmac.compare_digest(got, fp):
            raise _Bad(f"fingerprint: {FP_DIFFERS}")
    conn_id = _one(f, "id")
    if not HOST_ID_RE.fullmatch(conn_id):
        raise _Bad("id")
    token_id = _one(f, "token_id")
    if not _TOKEN_ID_RE.fullmatch(token_id):
        raise _Bad("token_id")
    secret = _strip_secret(form)
    if not 1 <= len(secret) <= SECRET_MAX or any(not 0x21 <= c <= 0x7E for c in secret):
        raise _Bad("secret")
    by, reason = (v[0].strip() if len(v := f.get(k, [])) == 1 else None for k in ("by", "reason"))
    if (bad := actions.check_who(by, reason)) is not None:
        raise _Bad(bad)
    try:
        check_secrets_dir(ctx.secrets_dir)
    except SecretsDirProblem as e:
        raise _Bad(f"secrets_dir: {e}") from None
    return url, fp, conn_id, token_id, by, reason  # type: ignore[return-value]


def _state_ok(ctx, **kw) -> None:
    """`check_state`; _CannotTell on a refusal or on any raise (the type only, 0068 r7)."""
    try:
        bad = check_state(ctx.state, ctx.config_dir, **kw)
    except Exception as e:  # noqa: BLE001
        raise _CannotTell(_act._why(e)) from None
    if bad:
        raise _CannotTell(_state_reason(bad))


def _taken(conn_id: str, cfg, props) -> bool:
    """A connection in `cfg` or an open `hypervisors[...]` proposal has this id, compared
    without case as the config's own uniqueness check does (0074 r4)."""
    want = conn_id.lower()
    conns = cfg.hypervisors if cfg is not None else ()
    return any(c.id.lower() == want for c in conns) or any(
        p.path.lower() == f"hypervisors[{want}]" for p in props
    )


def _check_id_free(ctx, conn_id: str, url: str) -> Callable[[str], str]:
    """_Bad("id") when a connection in the live config or an open `hypervisors[...]` proposal
    has this id (ids compare without case, as the config's own uniqueness check, 0074 r4);
    _CannotTell when the state or the config cannot be read. Else the request's free-text
    redactor: the config's and the open proposals' addresses, the board's paths, and this
    connection's URL host as `<address of <id>>` (0068 r7, 0070 r2)."""
    _state_ok(ctx, read_only=True)
    try:
        cfg = _live_or_none(ctx.config_dir)
        store = open_read_only(ctx.state)
        try:
            props = store.open_proposals()
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - the type only (0068 r7)
        raise _CannotTell(_act._why(e)) from None
    if cfg is None:
        raise _CannotTell("no config version")
    if _taken(conn_id, cfg, props):
        raise _Bad("id")
    this = SimpleNamespace(path=f"hypervisors[{conn_id}]", value={"url": url}, evidence={})
    return _redact.build(cfg, ctx, [*props, this]).free


def _roles(result: ProbeResult) -> tuple[int, str]:
    """(k distinct storage names, `<name> (<roles>)` joined `, `), names merged across nodes in
    first-seen order; roles in the fixed order snapshot, qcow2 snapshot, backup (0074 r6)."""
    seen: dict[str, set[str]] = {}
    for row in result.storages:
        seen.setdefault(row.storage, set()).update(role_names(row.snapshot, row.backup))
    parts = [f"{name} ({role_text(roles)})" for name, roles in seen.items()]
    return len(seen), ", ".join(parts)


def _added_text(conn_id: str, pid: int, result: ProbeResult) -> tuple[int, str]:
    k, names = _roles(result)
    seen = f"{k} storages seen ({names})" if k else "0 storages seen"
    msg = (
        f"hypervisor {conn_id}: token works; {seen}; proposal #{pid} added: approve it on "
        "Proposals, then run inventory"
    )
    if not k:
        msg += NO_STORAGES
    if result.nodes_total > result.nodes_listed:
        msg += NODES_CUT
    return k, msg


def _probe(ctx, a: _Add, secret: bytearray) -> ProbeResult | tuple[str, str]:
    """The probe's result, or (step, why) with a fixed text (0074 r4). Any HvFailed that is
    not a ProbeFailed (a node named ".." makes `pve_path` raise one) is step `api` with its own
    fixed text; any other exception is step `api` with its type name only."""
    try:
        # the 0053 str-copy limit (0074 r12): PveApi takes str
        return probe(
            a.conn,
            secret.decode("ascii"),
            connect=ctx.hv_connect,
            clock=ctx.monotonic,
            stop=ctx.import_stop,
        )
    except ProbeFailed as e:
        return e.step, a.free(str(e))
    except HvFailed as e:  # its own text, through the request's redactor (0068 r7)
        return "api", a.free(str(e))
    except Exception as e:  # noqa: BLE001 - the type only: the text may hold anything
        return "api", type(e).__name__


def _failed(ctx, store, a: _Add, step: str, why: str, text: str | None = None) -> str:
    """Write the `hypervisor_add_failed` row (0074 r9); the message (`text` overrides the
    step's own)."""
    payload = {"id": a.conn.id, "step": step, "why": why}
    payload |= {"by": a.by, "reason": a.reason, "via": "board"}
    with _act._LOCK:
        store.ledger_append(FAILED, None, payload)
    _log(f"hv_add failed {step}")
    text = text or {
        "api": f"cannot reach the API: {why}",
        "write": f"cannot write the token file: {why}",
        "proposal": f"proposal refused: {why}; the token file was removed",
    }.get(step, why)
    return f"hypervisor {a.conn.id}: {text}"


def _drop_pending(ctx, session, a: _Add) -> None:
    """Clear the pending certificate only while it is still the one this request used: a
    newer `hv_cert` read in another tab survives."""
    ctx.sessions.clear_pending_cert(session.token, only=(a.conn.url, a.conn.tls_fingerprint))


def _run(ctx, session, store, a: _Add, secret: bytearray) -> str:
    """Probe, then write the token file, the proposal and the ledger row, in that order
    (0074 r4, r5, r9). The message."""
    got = _probe(ctx, a, secret)
    if isinstance(got, tuple):
        step, why = got
        if step == "pin":
            _drop_pending(ctx, session, a)  # read it again (0074 r4)
        return _failed(ctx, store, a, step, why)
    result = got
    evidence = {"storages": [asdict(row) for row in result.storages]}
    taken, unsure, wfail, pfail, r = False, None, None, None, None
    with _act._LOCK:  # the board's writers, one at a time; the CLI holds no board lock
        # 0074 r5: the id check again, right before the write (the probe took up to 90 s)
        try:
            taken = _taken(a.conn.id, _live_or_none(ctx.config_dir), store.open_proposals())
        except Exception as e:  # noqa: BLE001 - the type only (0068 r7)
            unsure = type(e).__name__
        if not taken and unsure is None:
            try:
                path = write_token(ctx.secrets_dir, a.conn.id, secret)
            except SecretsDirProblem as e:
                wfail = str(e)
            except OSError as e:
                wfail = type(e).__name__
            else:
                try:
                    r = person_propose(
                        store, ctx.config_dir, f"hypervisors[{a.conn.id}]", a.value,
                        a.by, a.reason, via="board", extra_evidence=evidence,
                    )  # fmt: skip
                except Exception as e:  # noqa: BLE001 - the type only; the file goes
                    remove_token(path)
                    pfail = type(e).__name__
                except BaseException:
                    remove_token(path)
                    raise
    if unsure is not None:
        text = f"cannot tell whether the id is free: {unsure}; nothing written"
        return _failed(ctx, store, a, "write", unsure, text)
    if taken:
        return _failed(ctx, store, a, "write", ID_TAKEN, f"{ID_TAKEN}; nothing written")
    if wfail is not None:
        return _failed(ctx, store, a, "write", wfail)
    if pfail is not None:
        return _failed(ctx, store, a, "proposal", pfail)
    assert r is not None
    if r.code != 0:
        remove_token(path)
        return _failed(ctx, store, a, "proposal", a.free(str(r.out)))
    pid = r.out[0]
    k, msg = _added_text(a.conn.id, pid, result)
    payload = {"id": a.conn.id, "proposal": pid, "storages": k}
    payload |= {"by": a.by, "reason": a.reason, "via": "board"}
    with _act._LOCK:
        store.ledger_append(ADDED, None, payload)
    _drop_pending(ctx, session, a)
    _log("hv_add added")
    return msg


def handle_add(ctx, session, form: ImportForm, now: datetime) -> _Resp:
    """One `POST /act/hv_add` after the app's gates, the setup lock and the CSRF check.

    In order: every field (400 naming it, no connection, 0074 r4, r12); the id against the live
    config and the open proposals; the writable state check and the store; then `_run`. Every
    outcome but 400 is a 303 to /setup with one address-free message, set after
    `Sessions.touch`. The router wipes the form when this returns."""
    try:
        url, fp, conn_id, token_id, by, reason = _check_fields(ctx, session, form)
        value = {
            "id": conn_id,
            "kind": "proxmox",
            "url": url,
            "token_id": token_id,
            "tls_fingerprint": cert.colon_hex(fp),
        }
        try:  # the value it is about to propose, through the config's own builder
            conn = _conn(value, f"hypervisors[{conn_id}]")
        except _validate.Failure:
            raise _Bad("id") from None
        red = _check_id_free(ctx, conn_id, url)
    except _Bad as e:
        _log("hv_add bad request")
        body = f"<p>bad request: {html.esc(e.args[0])}</p>"
        return _Resp(400, html.page("Bad request", body, session.csrf))
    except _CannotTell as e:
        _log("hv_add cannot tell")
        return _say(ctx, session, f"hypervisor {conn_id}: cannot tell: {e.args[0]}")
    a = _Add(conn, value, by, reason, red)
    secret = form.secrets["secret"]
    try:
        _state_ok(ctx, busy_timeout=BOARD_BUSY_TIMEOUT)
    except _CannotTell as e:
        _log("hv_add cannot tell")
        return _say(ctx, session, f"hypervisor {conn_id}: cannot tell: {e.args[0]}", red)
    try:
        store = ctx.open_store(ctx.state)
    except Exception as e:  # noqa: BLE001 - the type only
        _log("hv_add cannot tell")
        return _say(ctx, session, f"hypervisor {conn_id}: cannot tell: {_act._why(e)}", red)
    try:
        msg = _run(ctx, session, store, a, secret)
    except Exception as e:  # noqa: BLE001 - the type only; a write may have happened
        _log("hv_add cannot tell")
        msg = (
            f"hypervisor {conn_id}: cannot tell: {_act._why(e)}; "
            "see Setup and Proposals for what was written"
        )
    finally:
        clean = _act._closed(store)
    return _say(ctx, session, msg + ("" if clean else _act._UNCLEAN), red)


def _say(ctx, session, msg: str, red: Callable[[str], str] | None = None) -> _Resp:
    """Touch, then the message through the free-text redactor (0068 r7, 0073 r7): the
    request's own (`_check_id_free`) when it was built, else the paths-only one."""
    ctx.sessions.touch(session.token)  # the probe may have taken up to 90 s
    ctx.sessions.say(session.token, free(ctx, msg) if red is None else red(msg))
    return _redirect(BACK)
