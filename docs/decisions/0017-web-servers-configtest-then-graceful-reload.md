<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0017 Web servers: configtest, then graceful reload

Status: accepted · Area: C. Before and after a change

## Decision

Web servers: configtest, then graceful reload. Apache/nginx are never reloaded on a failed configtest.
