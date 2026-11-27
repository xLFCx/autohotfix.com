# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Two checks of the reboot phase (`_run_reboot`, decisions 0023, 0026, 0031, 0049 rule 4).

`stopped_groups` (ruling Q): a group whose configured member (by `reboot_group`, else the
host's own id) has an open host hold or an open needs-human on tree `reboot` is stopped for
the run; that member never reaches `reboot_needs`, so without this the rest of its group
would reboot. Unreadable: raises (the caller starts nothing).

`fresh_need` (ruling R): the host lock is released between the host pass and its turn, so a
person may reboot the host meanwhile (`autohotfix reboot`, or by hand). Under the turn's lock
the planned need is refused (did_not_run "rebooted since it was planned") when a
`change_reboot` / `change_restart_ct` row for the host was recorded after the need was
planned (one whose outcome is did_not_run sent nothing and does not count), or when the boot
id now differs from the one it was planned on. A read that fails is did_not_run. A container
shares its node's boot id: a container restarted by hand is NOT seen, only one recorded in
the ledger.
"""

from __future__ import annotations

from autohotfix.config.model import Config, Host
from autohotfix.engine._run_reboot_plan import REBOOT, RebootNeed
from autohotfix.engine._run_reboot_turn import KINDS, reboot_row
from autohotfix.engine.schedule import RowPlan
from autohotfix.state.holds import open_holds
from autohotfix.state.needs_human import open_needs_human
from autohotfix.state.store import Store

SINCE = "rebooted since it was planned"


def _exc(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}"[:300]


def group_of(host: Host) -> str:
    return host.reboot_group or host.id


def stopped_groups(cfg: Config, store: Store) -> dict[str, str]:
    """group -> why it is stopped this run. Raises when the holds or needs-human cannot be
    read."""
    holds = open_holds(store)
    nh = {n.host for n in open_needs_human(store) if n.tree == REBOOT}
    out: dict[str, str] = {}
    for h in sorted(cfg.hosts, key=lambda h: h.id):
        g = group_of(h)
        if g in out:
            continue
        if h.id in holds:
            out[g] = f"group {g} stopped: {h.id} needs a person (host held; decision 0026)"
        elif h.id in nh:
            out[g] = (f"group {g} stopped: {h.id} needs a person (open needs-human on tree "
                      "reboot; decision 0023)")  # fmt: skip
    return out


def fresh_need(ctx, store: Store, need: RebootNeed):
    """`need_of` for the phase's turn: the planned need, or a did_not_run row."""

    def need_of(runner) -> RebootNeed | RowPlan:
        if need.boot_id is None or need.ledger_id is None:
            return reboot_row(need.host, "did_not_run", "the planned need carries no boot id "
                              "or ledger position (ruling R)")  # fmt: skip
        try:
            later = [r for r in store.ledger(need.host)
                     if r.id > need.ledger_id and r.kind in KINDS.values()
                     and not (isinstance(r.payload, dict)
                              and r.payload.get("outcome") == "did_not_run")]  # fmt: skip
        except Exception as e:  # noqa: BLE001 - cannot prove no reboot happened
            return reboot_row(need.host, "did_not_run", f"cannot read the ledger: {_exc(e)}")
        if later:
            why = f"{SINCE}: {later[0].kind} at {later[0].at} (decision 0049)"
            return reboot_row(need.host, "did_not_run", why)
        try:
            facts = ctx.reboot.facts(runner, kernel=need.kind == "reboot")
        except Exception as e:  # noqa: BLE001 - BootProbeFailed or worse: nothing sent
            why = getattr(e, "reason", None) or _exc(e)
            return reboot_row(need.host, "did_not_run", f"boot facts: {why} (decision 0021)")
        if facts.boot_id != need.boot_id:
            why = f"{SINCE}: boot id {need.boot_id} is now {facts.boot_id} (decision 0049)"
            return reboot_row(need.host, "did_not_run", why)
        return need

    return need_of
