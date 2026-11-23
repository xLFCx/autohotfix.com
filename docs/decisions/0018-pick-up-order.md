<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0018 Pick-up order

Status: accepted · Area: C. Before and after a change

## Decision

Pick-up order. Graceful reload where the service supports it; otherwise drain; otherwise precheck, restart, smoke test. A graceful reload does not load an upgraded server process itself — that needs a full restart inside the window.
