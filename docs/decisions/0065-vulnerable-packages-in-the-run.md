<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0065 Vulnerable packages in the run

Status: accepted (op 2026-11-28) · Area: A. Choosing what to install

## Decision

a vulnerable package is fixed through the normal lanes and gates where that can be automatic. Otherwise its row says exactly what is open and what a person can do.

## Rules

1. **Every row of a vulnerable package carries `vulns`** (sorted, shaped as in 0064 r6), and its `why` names them.
2. **Direct package.**
   - The target is unchanged (0001, 0002, 0005, 0007).
   - When the target fixes every vulnerability with a known fix, the why ends `; fixes <ids>`.
   - Otherwise the why says what stays open:
     - a fixing same-major release younger than the floor: `; <ids> fixed in <v>, eligible at <t>; now only by hand: autohotfix lane <kind> --host <h> --tree <t> --pkg <name>==<v> --waive-age --by … --reason … (decision 0066)`;
     - the fix exists only in a major: the major row names the ids;
     - no known fix: `; no fixed release for <ids>`.
   - A package with no other row and no known fix gets a `needs_you` row: `known vulnerability <ids>; no fixed release`.
3. **Transitive pip package** (in the venv, not named by the manifest) with a known fix:
   - Its row's target is the **smallest** same-major release, at least the floor old, that fixes every vulnerability with a known fix.
   - It is planned, previewed and applied like a direct row: 0005–0009, pickup, verify, rollback, the window and the queue.
   - The manifest is not changed.
   - A fix that is only young is a `wait` row with the r2 command. A fix only in a major is a `major` row. No known fix is a `needs_you` row.
4. **Transitive npm package:** never automatic. A `needs_you` row, keyed by the package name, with why `<lock path> <installed> has <ids>; fixed in <v>: update the package that requires it`, or `no fixed release`.
5. **Unchanged:**
   - a transitive package with no vulnerability gets no row;
   - vulnerability rows do not alert (0061 r3);
   - `explain` shows them with their `vulns`;
   - on a watch host, r3 rows follow 0058 like any row.

(amended 2026-12-06, 0081 r2: a row with no fixed release (r2, r3, and the npm `no fixed release` of r4) has the status `held_upstream`, not `needs_you`, with its why unchanged; every vulnerable row also carries `unfixed`, the labels with no fixed release. The pip row whose inventory reads disagree stays `needs_you`.)

## Tests

- A direct row annotated "fixes".
- A direct target that does not reach the fix, and a fix that is young, give the waive-age command.
- No fix gives needs_you.
- A transitive pip fix row targets the smallest fixing release.
- A transitive fix outside the parent's range is held (0009).
- An npm transitive is needs_you with its lock path.
- A clean transitive gets no row.

(amended 2026-12-06, 0081 r2: "No fix gives needs_you" now reads "No fix gives held_upstream", and r4's npm transitive with `no fixed release` is a `held_upstream` row, not `needs_you`; an npm transitive with a known fix stays `needs_you` with its lock path. r5's "vulnerability rows do not alert" still holds for vulnerabilities that have a fix; a row whose `unfixed` is not empty opens `vuln_unfixed/<host>` (0061 as amended, 0081 r5).)
