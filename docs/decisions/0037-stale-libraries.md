<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0037 Stale libraries

Status: accepted · Area: F. OS packages

## Decision

Stale libraries. Restart the services that hold them when the service is restartable; core system services (message bus, networking, VPN tunnels, login sessions) mean a reboot instead.
