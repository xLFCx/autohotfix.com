-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 GIGDATA LLC

-- Launch review B6: `run` writes one run_summary (every row of every host) per run, so an
-- append-only ledger grew without bound. run_summary becomes the ONE kind that may be
-- deleted (`Store.append_run_summary` keeps the newest RUN_SUMMARY_KEEP); every other kind
-- stays append-only. ledger_no_update (0001) and ledger_no_replace (0002) are unchanged, so
-- no row of any kind, a summary included, can be edited or replaced.
DROP TRIGGER ledger_no_delete;

CREATE TRIGGER ledger_no_delete BEFORE DELETE ON ledger
WHEN OLD.kind IS NOT 'run_summary'
BEGIN
    SELECT RAISE(ABORT, 'ledger is append-only');
END;

-- The readers ask by kind (`kind IN (...)`, the newest of a kind); the prune walks the summaries.
CREATE INDEX ledger_kind ON ledger (kind, id);
