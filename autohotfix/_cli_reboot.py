# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`autohotfix reboot --host H --by WHO --reason WHY [--outside-window]` plus run's flags
(`--config-dir --state --keys-dir --known-hosts [--secrets-dir]`): reboot one host, or restart
its container, now, run by a person (decision 0049 rule 10). It is the reboot phase's own
per-host path (`_run_reboot_turn.host_turn`) for ONE host, outside of the group queue; but
another member of its reboot group with an open hold or a change in flight refuses it
("group G busy: H", exit 2, ruling V). Package holds (decision 0081 r4) are read as `run`
reads them: a held reboot_work package is never installed; unreadable: refused (exit 2).

Refused before anything is read from the host (exit 2): a state DB that is not ours, a config
that does not load, an unknown or unapproved host, `reboot: never` ("reboot is never for this
host"; `ask` is allowed: this command IS the ask), and a closed reboot window unless
`--outside-window` is given. The turn then honours, like the phase: the host lock, the kill
switch and the breaker, a pause or hold, an open needs-human on tree `reboot`, the window
(again), the self-guard (ruling P) and the safety net (0048).

The need is planned the way a host pass plans it: the apt plan and the stale scan give the
reasons (the apt index refresh is recorded, as in `run`), then the boot facts
(`_run_reboot_plan.read_need`). No reason, a container's kernel packages, a Proxmox node and
a host with no hypervisor block are refused / needs_you (exit 2). The `change_started` and
`change_reboot` / `change_restart_ct` rows carry `waivers` {by, reason, outside_window}
(decision 0011). Stdout is one JSON object {outcome, row, changes}. Exit 0 when the change
passed with every check, 1 when it failed after a write (or a preview changed the target),
2 when nothing was sent. Never a traceback.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, replace

from autohotfix import _cli_run
from autohotfix._cli_args import one_line
from autohotfix._cli_controls import host_id
from autohotfix.config import ConfigError, load_live
from autohotfix.config.window import in_window
from autohotfix.engine._run_apt import plan_into as plan_apt_into
from autohotfix.engine._run_change import WAIVERS, RunState, tag_base
from autohotfix.engine._run_plan import HostPlan
from autohotfix.engine._run_reboot_plan import NO_NET, read_need
from autohotfix.engine._run_reboot_turn import OUTSIDE, Turn, host_turn, reboot_row
from autohotfix.engine._run_stale import plan_stale
from autohotfix.engine.record import record_result
from autohotfix.engine.schedule import RowPlan
from autohotfix.state.bad_releases import open_bad_releases
from autohotfix.state.pkg_holds import expire, open_pkg_holds
from autohotfix.state.store import Store

NEVER = "reboot is never for this host"
NO_REASON = "nothing asks for a reboot of this host (decision 0049 rule 1)"


class _Refused(Exception):
    pass


def add_reboot_parser(sub, parser_class) -> None:
    p = sub.add_parser("reboot", help="reboot one host now, run by a person (decision 0049)")
    _cli_run.add_run_args(p)
    p.add_argument("--host", required=True, type=host_id)
    p.add_argument("--by", required=True, type=one_line, help="who (0011)")
    p.add_argument("--reason", required=True, type=one_line, help="why (0011)")
    p.add_argument("--outside-window", action="store_true",
                   help="reboot although the reboot window is closed (recorded)")  # fmt: skip


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def _need_of(ctx, cfg, host, store: Store, st: RunState, now):
    """The host's need, planned as a host pass plans it, or its row."""

    def need_of(runner):
        plan = HostPlan()
        plan_apt_into(ctx, cfg, host, store, st, runner, now, plan)
        plan_stale(ctx, host, store, st, runner, plan)
        st.failed.extend(plan.failed)
        for kind, payload in plan.evidence:  # 0040: keep what the preview did
            try:
                record_result(store, kind, host.id, payload | {"waivers": WAIVERS})
            except Exception as e:  # noqa: BLE001
                st.failed.append(f"{host.id}: preview evidence not recorded: {_exc(e)}")
        got = read_need(ctx, cfg, host, store, st, runner, plan)
        if isinstance(got, RowPlan):
            return got
        if got is None:
            return reboot_row(host.id, "refused", NO_REASON)
        if got.kind == "refused":
            return reboot_row(host.id, "refused", got.why)
        if got.kind == "node_steps" or host.hypervisor is None:
            why = got.why if got.kind == "node_steps" else f"{got.why}; {NO_NET}"
            return reboot_row(host.id, "needs_you", why)
        return got

    return need_of


def reboot_one(
    ctx, host_name: str, by: str, reason: str, outside: bool, via: str | None = None
) -> tuple[int, dict]:
    """(exit code, the JSON object). Raises `_Refused` before anything is read from a host.
    `via="board"` (the board's Reboot button, launch review B8) adds `via` to the recorded
    person; the CLI passes None and its rows are unchanged."""
    try:
        cfg = load_live(ctx.config_dir)[1]
    except ConfigError as e:
        raise _Refused(f"config: {e}") from None
    host = next((h for h in cfg.hosts if h.id == host_name), None)
    if host is None:
        raise _Refused(f"unknown host {host_name!r}")
    if not host.approved:
        raise _Refused(f"host {host.id} is not approved")
    if host.reboot == "never":
        raise _Refused(f"{NEVER} ({host.id}) (decision 0049 rule 3)")
    now = ctx.now()
    if not outside and not in_window(host.windows, "reboot", now):
        raise _Refused(OUTSIDE)
    st = RunState(tag_base=tag_base(now).replace("run-", "reboot-", 1))
    person = {"by": by, "reason": reason, "outside_window": outside}
    if via is not None:
        person["via"] = via
    store = Store(ctx.state)
    try:
        try:  # decision 0081 r4: as `run` reads them; never "nothing is held" (0021)
            expire(store, now)
            ctx = replace(ctx, pkg_holds=open_pkg_holds(store, now))
        except Exception as e:  # noqa: BLE001 - nothing was read from the host yet
            raise _Refused(f"cannot read package holds: {_exc(e)}") from None
        try:  # decision 0082: the same for bad releases
            ctx = replace(ctx, bad_releases=open_bad_releases(store))
        except Exception as e:  # noqa: BLE001 - nothing was read from the host yet
            raise _Refused(f"cannot read bad releases: {_exc(e)}") from None
        turn: Turn = host_turn(ctx, cfg, host, store, st, _need_of(ctx, cfg, host, store, st, now),
                               person)  # fmt: skip
    finally:
        store.close()
    if turn.verdict == "passed" and not st.failed:
        outcome, code = "passed", 0
    elif turn.verdict != "not_started" or st.failed:
        outcome, code = "failed", 1
    else:
        outcome, code = "did_not_run", 2
    out = {"outcome": outcome, "row": asdict(turn.row), "failed": list(st.failed),
           "changes": [asdict(c) for c in st.changes]}  # fmt: skip
    return code, out


def run_reboot(a: argparse.Namespace, check_state) -> int:
    """`check_state` is cli._check_state: the same bootstrapped-DB gate `run` uses."""
    if bad := check_state(a.state, a.config_dir):
        sys.stderr.write(f"autohotfix: {bad}\n")
        return 2
    try:
        code, out = reboot_one(_cli_run._ctx(a), a.host, a.by, a.reason, a.outside_window)
    except _Refused as e:
        sys.stderr.write(f"autohotfix: reboot refused: {e}\n")
        return 2
    except Exception as e:  # noqa: BLE001 - host_turn never raises; if anything did, say so
        sys.stderr.write(f"autohotfix: reboot: {_exc(e)}\n")
        return 2
    if code != 0:
        sys.stderr.write(f"autohotfix: reboot {out['outcome']}: {out['row']['why']}\n")
    try:
        sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
        sys.stdout.flush()
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"autohotfix: cannot write the result: {_exc(e)}\n")
        return code or (1 if out["changes"] else 2)
    return code
