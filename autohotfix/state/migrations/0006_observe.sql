-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 GIGDATA LLC

-- Mutable (not the ledger): observation aggregates and per-host sampling state (decision 0056).
CREATE TABLE observe_hosts (
    host_id TEXT PRIMARY KEY,
    period_start TEXT,
    period_hours INTEGER NOT NULL DEFAULT 48,
    last_slot INTEGER,
    last_at TEXT,
    last_error TEXT
);
CREATE TABLE observe_hours (
    host_id TEXT NOT NULL,
    hour TEXT NOT NULL,
    doc TEXT NOT NULL,
    PRIMARY KEY (host_id, hour)
);
CREATE TABLE observe_cursors (
    host_id TEXT NOT NULL,
    basename TEXT NOT NULL,
    inode INTEGER NOT NULL,
    offset INTEGER NOT NULL,
    PRIMARY KEY (host_id, basename)
);
