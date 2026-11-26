<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0025 Breaker

Status: accepted · Area: D. Failure and rollback

## Decision

Breaker. Two needs-human results within 24 h stop all automatic writes until a person resumes them.

A refusal proven to come before any write is still needs-human but is not counted: see [0047](0047-a-refusal-before-any-write-does-not-count-toward-the-breaker.md).
