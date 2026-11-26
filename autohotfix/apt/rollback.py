# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt rollback from the saved .deb copies (decisions 0028, 0020, 0026, 0046).

Order:
1. `dpkg --configure -a` ONLY when the apply may have been interrupted (the install was sent
   and no exit code came back: unreachable, timed out, output over the cap, a raise). When
   apt returned an exit code, dpkg finished; re-running a broken postinst gains nothing.
2. Install the saved packages with downgrades allowed (they replace any half-configured one).
3. `dpkg --audit`; only when it is not clean, `dpkg --configure -a` once and audit again.
4. Prove the versions equal `before` and the whole package set equals the pre-write snapshot.
`ok` only when the install, the (last) audit, the versions and the package set are verified;
a non-zero `configure -a` is recorded but does not decide. Any step that could not run makes
`all_checks_ran` False (the run then holds the host). This proves dpkg's state, not the
services' nor what a maintainer script changed outside dpkg (decision 0046).
"""

from __future__ import annotations

import re

from autohotfix.apt.apply import WRITE_ENV, apt_exit_seen
from autohotfix.apt.probe import AptProbeFailed, dpkg_audit, installed
from autohotfix.apt.snapshot import describe, diff, skip_names, snapshot
from autohotfix.lanes.result import LaneResult, RollbackResult, Step
from autohotfix.target.runner import Result, Runner, TargetUnreachable

_TIMEOUT = 1800.0
_DEB_RE = re.compile(r"^/[A-Za-z0-9._+%~:/-]+\.deb$")
_INSTALL = [
    "apt-get",
    "install",
    "-q",
    "-y",
    "--allow-downgrades",
    "--no-remove",
    "--no-install-recommends",
    "-o",
    "Dpkg::Options::=--force-confold",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "--",
]


def _cmd(runner: Runner, name: str, argv: list[str], steps: list[Step]) -> bool | None:
    """Run one command; True/False = rc 0 or not, None = could not run (recorded)."""
    try:
        res: Result = runner.run(WRITE_ENV + argv, timeout=_TIMEOUT)
    except TargetUnreachable as e:
        steps.append(Step(name, False, f"unreachable: {e}"))
        return None
    if res.timed_out or res.overflow:
        steps.append(Step(name, False, "timed out" if res.timed_out else "output over the cap"))
        return None
    tail = res.stderr.decode("utf-8", "replace").strip()[-300:]
    steps.append(Step(name, res.rc == 0, "" if res.rc == 0 else f"rc {res.rc}: {tail}"))
    return res.rc == 0


def _deb_archs(debs: list[str], tokens) -> dict[str, str]:
    """requested token -> arch. A qualified `name:arch` token takes its qualifier; a bare
    token takes the arch of the one saved `<name>_<version>_<arch>.deb` that no qualified
    token of the same name claims (none or several left: not guessed)."""
    by_name: dict[str, set[str]] = {}
    for d in debs:
        parts = d.rsplit("/", 1)[-1][: -len(".deb")].split("_")
        if len(parts) == 3:
            by_name.setdefault(parts[0], set()).add(parts[2])
    toks = list(tokens)
    out = {t: t.partition(":")[2] for t in toks if ":" in t}
    for tok in toks:
        if ":" not in tok:
            left = by_name.get(tok, set()) - {a for t, a in out.items() if t.startswith(tok + ":")}
            if len(left) == 1:
                out[tok] = next(iter(left))
    return out


def rollback_apt(runner: Runner, res: LaneResult) -> RollbackResult:
    steps: list[Step] = []
    debs = list(res.backups)
    bad = [d for d in debs if not _DEB_RE.fullmatch(d)]
    if not debs or not res.before or bad:
        why = f"unusable rollback copy {bad[0]!r}" if bad else "no rollback copies or versions"
        return RollbackResult(False, False, (Step("rollback precheck", False, why),))
    archs = _deb_archs(debs, res.before)
    configure = ["dpkg", "--force-confold", "--force-confdef", "--configure", "-a"]
    ran = True
    if not apt_exit_seen(res):  # interrupted: finish dpkg's work first (rc: see above)
        ran = _cmd(runner, "dpkg --configure -a", configure, steps) is not None
    got = _cmd(runner, "apt-get install saved packages", _INSTALL + debs, steps)
    ran = ran and got is not None
    ok = bool(got)
    try:
        audit = dpkg_audit(runner)
        steps.append(audit)
        if not audit.ok:
            ran = ran and _cmd(runner, "dpkg --configure -a", configure, steps) is not None
            audit = dpkg_audit(runner)
            steps.append(audit)
        ok = ok and audit.ok
    except AptProbeFailed as e:
        steps.append(Step("dpkg audit", False, f"could not run: {e}"))
        ran = ok = False
    try:
        now = installed(runner, list(res.before), archs)
        wrong = [f"{n} is {now[n]}, want {v}" for n, v in res.before.items() if now[n] != v]
        steps.append(Step("versions restored", not wrong, "; ".join(wrong)))
        ok = ok and not wrong
    except (AptProbeFailed, ValueError) as e:
        steps.append(Step("versions restored", False, f"could not read: {e}"))
        ran = ok = False
    try:
        if not res.pkg_snapshot:
            raise AptProbeFailed("no pre-write package snapshot to compare with")
        skip = skip_names((n, archs.get(n, "")) for n in res.before)
        extra = diff(res.pkg_snapshot, snapshot(runner), skip)
        steps.append(Step("package set restored", not extra, describe(extra)))
        ok = ok and not extra
    except AptProbeFailed as e:
        steps.append(Step("package set restored", False, f"could not check: {e}"))
        ran = ok = False
    return RollbackResult(ok and ran, ran, tuple(steps))
