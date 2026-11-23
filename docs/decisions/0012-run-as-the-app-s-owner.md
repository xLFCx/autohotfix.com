<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0012 Run as the app's owner

Status: accepted · Area: B. Who runs it

## Decision

Run as the app's owner. All package and build work in an app directory runs as that directory's owner, never root. Afterwards, any new root-owned file in the tree is a needs-human finding. *Why:* root-owned files break the next update.
