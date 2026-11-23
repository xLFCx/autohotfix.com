-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 GIGDATA LLC

-- INSERT OR REPLACE deletes the conflicting row without firing DELETE triggers
-- (recursive_triggers is off), so refuse any insert that reuses an existing id.
CREATE TRIGGER ledger_no_replace BEFORE INSERT ON ledger
WHEN NEW.id IS NOT NULL AND EXISTS (SELECT 1 FROM ledger WHERE id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'ledger is append-only');
END;
