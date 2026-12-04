# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`appliance ...` subcommands for the Alpine image (decision 0078 r8).

Today: `appliance job sample|notify|run`, `appliance readdress`, `appliance firstboot`,
`appliance console --tty PATH`, `appliance patch`. Later tasks add more groups: register each with one
`_GROUPS` entry (name -> (add_parser, run)) and the dispatcher below needs no other change.
"""

from __future__ import annotations

import argparse
import socket

from autohotfix.appliance import console, firstboot, jobs, layout, patch, readdress
from autohotfix.localrun import SubprocessRunner


def _add_job(sub, parser_class) -> None:
    p = sub.add_parser("job", help="a cron job on the image (waits until config exists)")
    p.add_argument("job_name", choices=jobs.JOBS)


def _run_job(a: argparse.Namespace) -> int:
    return jobs.main(a.job_name, layout, SubprocessRunner())


def _add_readdress(sub, parser_class) -> None:
    sub.add_parser("readdress", help="re-issue the TLS certificate when the address changed")


def _run_readdress(a: argparse.Namespace) -> int:
    return readdress.main(layout, SubprocessRunner(), socket.gethostname())


def _add_firstboot(sub, parser_class) -> None:
    sub.add_parser("firstboot", help="find, check and (only when blank) set up the data disk")


def _run_firstboot(a: argparse.Namespace) -> int:
    return firstboot.main(layout, SubprocessRunner(), socket.gethostname())


def _add_console(sub, parser_class) -> None:
    p = sub.add_parser("console", help="the VM console screen and menu (run from inittab)")
    p.add_argument("--tty", required=True, help="the terminal to draw on, e.g. /dev/tty1")


def _run_console(a: argparse.Namespace) -> int:
    return console.main(a.tty, layout, SubprocessRunner())


def _add_patch(sub, parser_class) -> None:
    sub.add_parser("patch", help="the nightly OS update: apk upgrade, restart, verify (root cron)")


def _run_patch(a: argparse.Namespace) -> int:
    return patch.main(layout, SubprocessRunner())


_GROUPS = {
    "job": (_add_job, _run_job),
    "readdress": (_add_readdress, _run_readdress),
    "firstboot": (_add_firstboot, _run_firstboot),
    "console": (_add_console, _run_console),
    "patch": (_add_patch, _run_patch),
}


def add_parsers(sub, parser_class) -> None:
    p = sub.add_parser("appliance", help="the appliance image's own commands (decision 0078)")
    asub = p.add_subparsers(dest="appliance_cmd", required=True, parser_class=parser_class)
    for add, _run in _GROUPS.values():
        add(asub, parser_class)


def run(a: argparse.Namespace) -> int:
    return _GROUPS[a.appliance_cmd][1](a)
