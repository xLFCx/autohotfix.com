# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The per-host inventory loop, shared by `autohotfix inventory` and the board (decisions
0054, 0055, 0076 r6).

``targets`` lists config hosts in config order, then the hosts that exist only in an open
``hosts[<id>]`` proposal. ``backends`` builds one connection per hypervisor; a connection that
cannot be built is a note on every host, never a stop. ``run_hosts`` inventories each target
in order, asking ``keep_going()`` before each one; the targets not reached are returned as
``not_started`` and get no ledger row. The CLI passes no ``keep_going``.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from autohotfix.config.model import Config, Host
from autohotfix.hypervisor.base import Backend, HvFailed
from autohotfix.hypervisor.secret import SecretProblem
from autohotfix.inventory.run import InventoryResult, inventory_host, ledger, proposed_hosts
from autohotfix.state.store import Store
from autohotfix.target.runner import Runner


class _ListOnce:
    """One `list_guests` per connection per run, shared by every host; the rest delegates."""

    def __init__(self, backend: Backend) -> None:
        self._b = backend
        self._got: object = None

    def list_guests(self):
        if self._got is None:
            try:
                self._got = self._b.list_guests()
            except HvFailed as e:
                self._got = e
        if isinstance(self._got, HvFailed):
            raise self._got
        return self._got

    def __getattr__(self, name):
        return getattr(self._b, name)


def targets(store: Store, cfg: Config) -> list[tuple[str, Host | None, str]]:
    """(id, Host | None, why): config hosts in config order, then proposal-only hosts."""
    return [(h.id, h, "") for h in cfg.hosts] + proposed_hosts(store, cfg)


def backends(
    cfg: Config,
    secrets_dir: Path | None,
    known_hosts: Path,
    make_backend: Callable[[object, Path, Path], Backend],
) -> tuple[dict[str, Backend], dict[str, str]]:
    """(connection id -> backend, connection id -> why it could not be built)."""
    out: dict[str, Backend] = {}
    errors: dict[str, str] = {}
    for conn in cfg.hypervisors:
        if secrets_dir is None:
            errors[conn.id] = "not listed: no --secrets-dir"
            continue
        try:
            out[conn.id] = _ListOnce(  # type: ignore[assignment]
                make_backend(conn, secrets_dir, known_hosts)
            )
        except SecretProblem as e:
            errors[conn.id] = f"secret: {e.reason}"
        except HvFailed as e:
            errors[conn.id] = e.why
        except Exception as e:  # noqa: BLE001 - one line; never a traceback
            errors[conn.id] = f"backend could not be built ({type(e).__name__})"
    return out, errors


def _one(store, cfg, host: Host, runner: Runner, backends, errors) -> InventoryResult:
    try:
        return inventory_host(store, cfg, host, runner, backends, errors)
    except Exception as e:  # noqa: BLE001 - one line; no traceback (frames may hold facts)
        res = InventoryResult("did_not_run", [], [f"inventory failed ({type(e).__name__})"])
        ledger(store, host.id, res)
        return res


def run_hosts(
    store: Store,
    cfg: Config,
    targets: list[tuple[str, Host | None, str]],
    make_runner: Callable[[Host], Runner],
    backends: dict[str, Backend],
    errors: dict[str, str],
    keep_going: Callable[[], bool] = lambda: True,
) -> tuple[list[tuple[str, InventoryResult]], list[str]]:
    """(results in target order, ids of the targets not started because keep_going() said
    stop). A ``None`` host is did_not_run with its why; ``make_runner`` is called outside the
    per-host guard, as the CLI always did (it handles a missing key itself)."""
    results: list[tuple[str, InventoryResult]] = []
    for n, (hid, host, why) in enumerate(targets):
        if not keep_going():
            return results, [t[0] for t in targets[n:]]
        if host is None:
            res = InventoryResult("did_not_run", [], [why])
            ledger(store, hid, res)
        else:
            res = _one(store, cfg, host, make_runner(host), backends, errors)
        results.append((hid, res))
    return results, []
