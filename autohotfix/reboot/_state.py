# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The state of one reboot change and how it ends (decisions 0021, 0026, 0028, 0049):
the `ChangeResult` with every step, the apt rollback when no reboot was sent, and the way
back a person takes when the host is held (rule 8: the revert command when a net exists)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace

from autohotfix.config.model import Config, Host
from autohotfix.engine._rollback_flow import CAUSE
from autohotfix.engine._run_reboot_plan import RebootNeed
from autohotfix.engine.change import ChangeResult
from autohotfix.engine.decide import Change, Decision
from autohotfix.lanes.result import LaneResult, RollbackResult, Step
from autohotfix.reboot.fns import RebootFns
from autohotfix.target.runner import Runner

LANE = "reboot"


def exc_text(e: BaseException) -> str:
    return getattr(e, "reason", None) or f"{type(e).__name__}: {e}"[:300]


@dataclass
class RebootChange:
    runner: Runner
    cfg: Config
    host: Host
    need: RebootNeed
    tag: str
    on_write_start: Callable[[], object]
    fns: RebootFns
    sleep: Callable[[float], None]
    clock: Callable[[], float]
    steps: list[Step] = field(default_factory=list)
    apt: LaneResult | None = None
    net: object = None
    sent: bool = False
    lane: str = LANE  # the Decision's reason (`restart_ct` for a container)

    def done(self, outcome, ran, *, rollback="not_needed", rsteps=(), refused=None,
             hold=False, before_write=False, pickups=(),
             needs_you=None) -> ChangeResult:  # fmt: skip
        changes = tuple(Change(a.up.qualified, a.up.old, a.up.new) for a in self.need.packages)
        d = Decision("apply", self.lane, None, changes)
        if self.apt is None:
            lane = LaneResult(outcome, ran, d, tuple(self.steps), (), (), write_sent=self.sent)
        else:
            lane = replace(self.apt, outcome=outcome, all_checks_ran=ran, decision=d,
                           steps=(*self.apt.steps, *self.steps),
                           write_sent=self.apt.write_sent or self.sent)  # fmt: skip
        if hold:  # the hold reason is the first failed step (hold_reason): it names the way back
            rsteps = self._way_back(tuple(rsteps))
        return ChangeResult(outcome, ran, lane, tuple(pickups), rollback, tuple(rsteps),
                            refused, hold, refused_before_write=before_write,
                            needs_you=needs_you)  # fmt: skip

    def _way_back(self, rsteps: tuple[Step, ...]) -> tuple[Step, ...]:
        text = f"way back: {self.revert()}"
        i = next((i for i, s in enumerate(rsteps) if s.name != CAUSE and not s.ok), None)
        if i is None:
            return (*rsteps, Step("revert", False, text))
        s = rsteps[i]
        return (*rsteps[:i], replace(s, detail=f"{text}; {s.detail}"), *rsteps[i + 1 :])

    def revert(self) -> str:
        """The way back a person takes (rule 8): the revert command when a net exists."""
        h, net = self.host, self.net
        kind, ref = getattr(net, "kind", None), getattr(net, "ref", None)
        part = " (incomplete)" if getattr(net, "incomplete", False) else ""
        if kind == "snapshot" and ref:
            return f"`autohotfix revert show --host {h.id} --snapshot {ref}`{part}"
        if kind == "backup" and ref:
            return f"restore backup {ref} ({getattr(net, 'where', '')}){part} by hand"
        hv = h.hypervisor
        if hv is not None and hv.pre_risky == "snapshot":
            return (f"`autohotfix revert show --host {h.id} --snapshot <the safety_net of "
                    f"change {self.tag}>`")  # fmt: skip
        if hv is not None and hv.pre_risky == "backup":
            return f"restore the backup of change {self.tag} by hand"
        return "no safety net was taken: recover the host by hand"

    def undo(self, cause: str, ran: bool) -> ChangeResult:
        """Roll the installed packages back (0028); no reboot was sent."""
        if self.apt is None:
            return self.done("failed", ran, rsteps=(Step("cause", True, cause),))
        try:
            rb = self.fns.rollback(self.runner, self.apt)
        except Exception as e:  # noqa: BLE001 - an unproven rollback holds (0026)
            rb = RollbackResult(False, False, (Step("rollback", False, exc_text(e)),))
        steps = (Step("cause", True, cause), *rb.steps)
        ok = "ok" if rb.ok else "failed"
        return self.done("failed", ran and rb.all_checks_ran, rollback=ok, rsteps=steps,
                         hold=not rb.ok)  # fmt: skip
