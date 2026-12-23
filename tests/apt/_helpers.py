# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Shared FakeRunner script pieces for the apt apply/rollback tests."""

from __future__ import annotations

from autohotfix.apt.download import DOWNLOAD
from autohotfix.apt.parse import AptUpgrade
from autohotfix.apt.preview import AptRow
from autohotfix.apt.probe import ENV
from autohotfix.target.runner import Result

DEB = "/var/cache/apt/archives/examplepkg_1.0-1_amd64.deb"
FMT = "${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n"


def res(rc=0, out="", err="", **kw):
    return Result(rc, out.encode(), err.encode(), **kw)


def step(argv, result):
    return (ENV + argv, None, result)


def fetched(rows, result=None):
    """The download of the exact set, before anything else of the change (decision 0083)."""
    specs = [f"{r.up.qualified}={r.up.new}" for r in rows]
    return step(DOWNLOAD + specs, result or res(0))


def query(*names):
    return ["dpkg-query", "-W", "-f", FMT, "--", *names]


def ver(name, v):
    return res(0, f"{name}\t{v}\tii \n")


def row(status="auto", deb=DEB, name="examplepkg", old="1.0-1", new="1.0-2"):
    return AptRow(AptUpgrade(name, old, new, "amd64", "Debian-Security", name), status, "", deb)


SNAP_ARGV = ["dpkg-query", "-W", "-f", FMT]


def snap_res(extra="", v="1.0-1", omit=()):
    rows = {"examplepkg": v, "otherpkg": "2.0-1", "libother1": "3.1-1"}
    lines = "".join(f"{n}\t{x}\tii \n" for n, x in rows.items() if n not in omit)
    return res(0, lines + extra)


def snap(v="1.0-1", **kw):
    return step(SNAP_ARGV, snap_res(v=v, **kw))
