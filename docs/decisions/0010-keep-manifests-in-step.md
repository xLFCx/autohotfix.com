<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0010 Keep manifests in step

Status: accepted · Area: A. Choosing what to install

## Decision

Keep manifests in step. After an install, the manifest and lock file are updated to the new version, editing only version numbers and keeping the existing pin style (exact, `~`, `^`). *Why:* otherwise the next rebuild silently reverts the update.
