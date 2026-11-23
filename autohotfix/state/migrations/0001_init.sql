-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 GIGDATA LLC

CREATE TABLE proposals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    source      TEXT NOT NULL,
    host_id     TEXT,
    path        TEXT NOT NULL,
    value       TEXT NOT NULL,
    evidence    TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'approved', 'rejected', 'superseded')),
    decided_by  TEXT,
    decided_at  TEXT
);

CREATE INDEX proposals_open_key ON proposals (host_id, path) WHERE status = 'open';

CREATE TABLE ledger (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    at       TEXT NOT NULL,
    kind     TEXT NOT NULL,
    host_id  TEXT,
    payload  TEXT NOT NULL
);

CREATE INDEX ledger_host ON ledger (host_id, id);

-- The ledger is the audit trail: append-only, enforced in the database itself.
CREATE TRIGGER ledger_no_update BEFORE UPDATE ON ledger
BEGIN
    SELECT RAISE(ABORT, 'ledger is append-only');
END;

CREATE TRIGGER ledger_no_delete BEFORE DELETE ON ledger
BEGIN
    SELECT RAISE(ABORT, 'ledger is append-only');
END;
