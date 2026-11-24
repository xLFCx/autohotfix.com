-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 GIGDATA LLC

-- Mutable (not the ledger): when each (host, tree, package) first became a candidate.
CREATE TABLE row_seen (
    host_id TEXT NOT NULL,
    tree TEXT NOT NULL,
    name TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    PRIMARY KEY (host_id, tree, name)
);
