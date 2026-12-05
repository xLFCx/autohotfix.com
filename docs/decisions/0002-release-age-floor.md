<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0002 Release-age floor

Status: accepted · Area: A. Choosing what to install

## Decision

Release-age floor. A release must be at least 24 h old (configurable, minimum 1 h) before it is installed; the floor applies to every package the install resolves, including dependencies. *Test:* a 3-hour-old release waits and the row shows when it becomes eligible.

(amended 2026-11-28 (plan 11), waiver: A person may waive it for one hand-run change (decision 0066).)

(amended 2026-12-05, launch review r4) npm: the floor is judged on the package a lock path really holds. An alias (`"x": "npm:<real>@<range>"`) is looked up under its real name (the lock entry's `name`, scoped names included), never under the alias. A changed entry whose real package cannot be told (an alias whose tarball URL is not a registry tarball, a name that is no package name), or whose tarball names another package or version than the lock, is refused before any lookup, like the other lock refusals (0024); this applies to decision 0003's deprecated check too.

(amended 2026-12-05, launch review r4, G1 fix round 1) Every added or changed npm lock entry, alias or not, must resolve to exactly the canonical registry tarball of its real package and version (`https://registry.npmjs.org/<real>/-/<base>-<version>.tgz`, a scope also written `%2f`); npm writes no other shape, so a query, fragment, dot segment or other encoded byte is refused. A path whose real package changes (an alias retargeted, same version or not) is refused, not judged: it is another package at that path (decision 0006), which a version decision cannot judge, and a same-version swap would otherwise read as no change at all.

(amended 2026-12-05, p27 G5) The canonical URL is built from the entry's own `version`, so that `version` must first parse as SemVer and hold none of `/`, `?`, `#` or `%`; otherwise the entry is refused ("not a SemVer version"). Without it a version such as `1.0.0/../../evil/-/evil-1.0.0` made a path-traversing URL canonical.
