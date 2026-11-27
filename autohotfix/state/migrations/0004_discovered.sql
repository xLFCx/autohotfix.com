-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 GIGDATA LLC

-- Mutable (not the ledger): what the last discover scan saw at each address (decision 0052).
-- Never config, never a proposal.
CREATE TABLE discovered (
    addr TEXT PRIMARY KEY,
    seen_at TEXT NOT NULL,
    ssh INTEGER NOT NULL,
    banner TEXT NOT NULL,
    os_guess TEXT NOT NULL,
    supported INTEGER NOT NULL,
    host_keys TEXT NOT NULL,
    mac TEXT,
    why TEXT NOT NULL
);
