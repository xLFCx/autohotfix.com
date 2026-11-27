-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 GIGDATA LLC

-- Mutable (not the ledger): one fact document per inventory run, newest 10 per host (decision 0054).
CREATE TABLE inventory (
    id INTEGER PRIMARY KEY,
    host_id TEXT NOT NULL,
    taken_at TEXT NOT NULL,
    doc TEXT NOT NULL
);
CREATE INDEX inventory_host ON inventory (host_id, id);
