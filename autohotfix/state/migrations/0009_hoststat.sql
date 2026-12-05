-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 GIGDATA LLC

-- Mutable (not the ledger): the latest host status and units per host, and a 24 h ring of
-- restart increments (decision 0079 r5). Unit names are stored with the instance cut.
CREATE TABLE hoststat_hosts (
    host_id TEXT PRIMARY KEY,
    at TEXT NOT NULL,
    ok INTEGER NOT NULL,
    why TEXT NOT NULL DEFAULT '',
    cpu_busy INTEGER,
    cpu_total INTEGER,
    cpu_pct REAL,
    mem_total INTEGER,
    mem_available INTEGER,
    load1 REAL,
    cores INTEGER,
    uptime_s REAL,
    kernel TEXT,
    distro TEXT,
    virt TEXT,
    reboot_required INTEGER NOT NULL DEFAULT 0,
    truncated INTEGER NOT NULL DEFAULT 0,
    missing TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE hoststat_units (
    host_id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    active TEXT NOT NULL,
    sub TEXT NOT NULL,
    result TEXT NOT NULL,
    unit_file TEXT NOT NULL,
    restarts INTEGER,
    memory INTEGER,
    since_s REAL,
    last_us INTEGER,
    next_us INTEGER,
    triggered INTEGER NOT NULL,
    count INTEGER NOT NULL,
    busy_samples INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host_id, name)
);
CREATE TABLE hoststat_restarts (
    host_id TEXT NOT NULL,
    name TEXT NOT NULL,
    at TEXT NOT NULL,
    n INTEGER NOT NULL
);
CREATE INDEX hoststat_restarts_at ON hoststat_restarts (at);
CREATE INDEX hoststat_restarts_unit ON hoststat_restarts (host_id, name);
