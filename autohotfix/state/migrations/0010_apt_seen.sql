-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 GIGDATA LLC

-- When a watch-mode apt update (package, candidate version) was first seen on a host
-- (decision 0080 r3). Separate from row_seen, the 0030 fair-queue clock.
CREATE TABLE apt_seen (
    host_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    PRIMARY KEY (host_id, name, version)
);
