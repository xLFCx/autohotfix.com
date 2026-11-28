-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 GIGDATA LLC

-- The last attempt (good or failed) per host: half of the compare-and-set (decision 0056 r7).
ALTER TABLE observe_hosts ADD COLUMN last_try_at TEXT;
