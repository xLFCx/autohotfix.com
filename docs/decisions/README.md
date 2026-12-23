<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Decisions

Every behaviour autohotfix implements starts as an accepted decision here, written for the public. Code is implemented from these entries alone. A new fix or feature gets a new entry first.

| # | Decision | Area |
|---|---|---|
| [0001](0001-exact-versions-only.md) | Exact versions only | A. Choosing what to install |
| [0002](0002-release-age-floor.md) | Release-age floor | A. Choosing what to install |
| [0003](0003-yanked-or-missing-releases-are-refused.md) | Yanked or missing releases are refused | A. Choosing what to install |
| [0004](0004-lookup-failure-is-did-not-run.md) | Lookup failure is did-not-run | A. Choosing what to install |
| [0005](0005-never-downgrade.md) | Never downgrade | A. Choosing what to install |
| [0006](0006-no-new-packages-without-approval.md) | No new packages without approval | A. Choosing what to install |
| [0007](0007-majors-are-never-automatic-in-v1.md) | Majors are never automatic in v1 | A. Choosing what to install |
| [0008](0008-nested-majors-are-refused.md) | Nested majors are refused | A. Choosing what to install |
| [0009](0009-blocked-by-another-package-s-range.md) | Blocked by another package's range | A. Choosing what to install |
| [0010](0010-keep-manifests-in-step.md) | Keep manifests in step | A. Choosing what to install |
| [0011](0011-holds-and-waivers-are-per-row-and-logged.md) | Holds and waivers are per row and logged | A. Choosing what to install |
| [0012](0012-run-as-the-app-s-owner.md) | Run as the app's owner | B. Who runs it |
| [0013](0013-tests-never-see-production-credentials.md) | Tests never see production credentials | B. Who runs it |
| [0014](0014-back-up-first.md) | Back up first | C. Before and after a change |
| [0015](0015-prove-a-preview-wrote-nothing.md) | Prove a preview wrote nothing | C. Before and after a change |
| [0016](0016-precheck-before-restart.md) | Precheck before restart | C. Before and after a change |
| [0017](0017-web-servers-configtest-then-graceful-reload.md) | Web servers: configtest, then graceful reload | C. Before and after a change |
| [0018](0018-pick-up-order.md) | Pick-up order | C. Before and after a change |
| [0019](0019-verify-the-pickup.md) | Verify the pickup | C. Before and after a change |
| [0020](0020-check-the-outcome-not-the-command.md) | Check the outcome, not the command | C. Before and after a change |
| [0021](0021-three-outcomes.md) | Three outcomes | C. Before and after a change |
| [0022](0022-roll-back-on-any-failure-after-install.md) | Roll back on any failure after install: | D. Failure and rollback |
| [0023](0023-needs-human-never-closes-itself.md) | Needs-human never closes itself | D. Failure and rollback |
| [0024](0024-refusals-before-any-write-close-themselves.md) | Refusals before any write close themselves | D. Failure and rollback |
| [0025](0025-breaker.md) | Breaker | D. Failure and rollback |
| [0026](0026-failed-rollback-holds-the-host.md) | Failed rollback holds the host | D. Failure and rollback |
| [0027](0027-snapshot-revert-is-button-only.md) | Snapshot revert is button-only | D. Failure and rollback |
| [0028](0028-os-rollbacks.md) | OS rollbacks | D. Failure and rollback |
| [0029](0029-disruptive-work-only-in-the-approved-window.md) | Disruptive work only in the approved window | E. Timing |
| [0030](0030-fair-queue.md) | Fair queue | E. Timing |
| [0031](0031-reboots-one-group-at-a-time.md) | Reboots one group at a time, | E. Timing |
| [0032](0032-one-writer-per-host.md) | One writer per host | E. Timing |
| [0033](0033-pause.md) | Pause | E. Timing |
| [0034](0034-kill-switch.md) | Kill switch | E. Timing |
| [0035](0035-kernel-bootloader-and-microcode-are-never-in-the-a.md) | Kernel, bootloader and microcode are never in the automatic apt set; | F. OS packages |
| [0036](0036-a-package-that-restarts-a-service-on-upgrade-is-ri.md) | A package that restarts a service on upgrade is risky: | F. OS packages |
| [0037](0037-stale-libraries.md) | Stale libraries | F. OS packages |
| [0038](0038-keep-alerting-while-it-fails.md) | Keep alerting while it fails | G. Alerts and visibility |
| [0039](0039-every-row-says-why-and-when.md) | Every row says why and when: | G. Alerts and visibility |
| [0040](0040-keep-the-evidence.md) | Keep the evidence | G. Alerts and visibility |
| [0041](0041-alert-path-tests-run-with-no-network.md) | Alert-path tests run with no network | G. Alerts and visibility |
| [0042](0042-config-only-through-the-validated-loader.md) | Config only through the validated loader; | H. Self-protection |
| [0043](0043-config-values-never-go-into-a-shell-string.md) | Config values never go into a shell string | H. Self-protection |
| [0044](0044-the-appliance-s-own-secrets.md) | The appliance's own secrets | H. Self-protection |
| [0045](0045-status-views-read-what-the-engine-reads.md) | Status views read what the engine reads | E. Timing / G. Reporting |
| [0046](0046-an-apt-rollback-proves-the-package-state.md) | An apt rollback proves the package state, not everything a package script did | D. Failure and rollback |
| [0047](0047-a-refusal-before-any-write-does-not-count-toward-the-breaker.md) | A refusal before any write does not count toward the breaker | D. Failure and rollback |
| [0048](0048-safety-nets-before-risky-changes.md) | Safety nets before risky changes | D. Failure and rollback |
| [0049](0049-reboots-reasons-verify-and-fallback.md) | Reboots: reasons, verify and fallback | D. Failure and rollback |
| [0050](0050-hypervisor-connections-and-credentials.md) | Hypervisor connections and credentials | H. Self-protection |
| [0051](0051-hypervisor-kinds.md) | Hypervisor kinds | H. Self-protection |
| [0052](0052-discovery.md) | Discovery | I. Onboarding |
| [0053](0053-import.md) | Import | I. Onboarding |
| [0054](0054-inventory.md) | Inventory | I. Onboarding |
| [0055](0055-matching-hosts-to-hypervisor-guests.md) | Matching hosts to hypervisor guests | I. Onboarding |
| [0056](0056-observation.md) | Observation | I. Onboarding |
| [0057](0057-window-proposals-from-observation.md) | Window proposals from observation | I. Onboarding |
| [0058](0058-low-risk-changes-during-the-watch.md) | Low-risk changes during the watch | I. Onboarding |
| [0059](0059-a-state-db-and-its-config-dir-are-paired.md) | A state DB and its config dir are paired | A. Foundation |
| [0060](0060-proposals-a-person-adds.md) | Proposals a person adds | I. Onboarding |
| [0061](0061-what-raises-an-alert.md) | What raises an alert | G. Alerts and visibility |
| [0062](0062-alert-channels.md) | Alert channels | G. Alerts and visibility |
| [0063](0063-alert-delivery.md) | Alert delivery | G. Alerts and visibility |
| [0064](0064-vulnerability-detection.md) | Vulnerability detection | A. Choosing what to install |
| [0065](0065-vulnerable-packages-in-the-run.md) | Vulnerable packages in the run | A. Choosing what to install |
| [0066](0066-waiving-the-age-floor-for-one-row.md) | Waiving the age floor for one row | A. Choosing what to install |
| [0067](0067-board-access.md) | Board access | H. Self-protection |
| [0068](0068-board-pages.md) | Board pages | G. Alerts and visibility |
| [0069](0069-board-actions.md) | Board actions | H. Self-protection |
| [0070](0070-board-proposals.md) | Board proposals | I. Onboarding |
| [0071](0071-board-observation-page.md) | Board observation page | I. Onboarding |
| [0072](0072-board-setup-page.md) | Board setup page | I. Onboarding |
| [0073](0073-board-import.md) | Board import | I. Onboarding |
| [0074](0074-board-hypervisor-connection.md) | Board hypervisor connection | I. Onboarding |
| [0075](0075-choosing-the-safety-net-on-setup.md) | Choosing the safety net on Setup | I. Onboarding |
| [0076](0076-running-onboarding-steps-from-the-board.md) | Running the onboarding steps from the board | I. Onboarding |
| [0077](0077-lan-access-through-a-tls-front.md) | LAN access through a TLS front | H. Self-protection |
| [0078](0078-the-appliance-image.md) | The appliance image | H. Self-protection |
| [0079](0079-hosts-overview-and-workers.md) | Hosts overview and workers page | G. Alerts and visibility |
| [0080](0080-apt-beside-unattended-upgrades.md) | apt updates beside unattended-upgrades | F. OS packages |
| [0081](0081-activity-held-upstream-package-holds.md) | Activity page, held upstream and package holds | G. Alerts and visibility |
| [0082](0082-a-rolled-back-release-is-held-everywhere.md) | A rolled-back release is held everywhere | D. Failure and rollback |
| [0083](0083-packages-are-downloaded-before-a-change-starts.md) | Packages are downloaded before a change starts | F. OS packages |
