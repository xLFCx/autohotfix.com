# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`appliance ...` subcommands for the Alpine image (decision 0078 r8).

Today: `appliance job sample|notify|run`. Later tasks add more groups: register each with one
`_GROUPS` entry (name -> (add_parser, run)) and the dispatcher below needs no other change.
"""

from __future__ import annotations

import argparse

from autohotfix.appliance import jobs, layout
from autohotfix.localrun import SubprocessRunner


def _add_job(sub, parser_class) -> None:
    p = sub.add_parser("job", help="a cron job on the image (waits until config exists)")
    p.add_argument("job_name", choices=jobs.JOBS)


def _run_job(a: argparse.Namespace) -> int:
    return jobs.main(a.job_name, layout, SubprocessRunner())


_GROUPS = {"job": (_add_job, _run_job)}


def add_parsers(sub, parser_class) -> None:
    p = sub.add_parser("appliance", help="the appliance image's own commands (decision 0078)")
    asub = p.add_subparsers(dest="appliance_cmd", required=True, parser_class=parser_class)
    for add, _run in _GROUPS.values():
        add(asub, parser_class)


def run(a: argparse.Namespace) -> int:
    return _GROUPS[a.appliance_cmd][1](a)
