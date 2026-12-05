# Contributing to autohotfix

Thanks for your interest in improving autohotfix.

## Contributor License Agreement

Before we can merge your first pull request, you need to sign the
[Contributor License Agreement](CLA.md) (CLA). The signing process is still
being set up, so we cannot accept contributions yet: please wait until this
section says how to sign. Issues and security reports are welcome now.

**Why we ask:** autohotfix is released under the AGPL-3.0-only and is also
offered under a commercial license by GIGDATA LLC. The CLA lets us include your
contribution in both. You keep the copyright to your work, and you remain free
to use it however you like.

## Before you open a pull request

- Open an issue first for anything larger than a small fix, so we can agree on
  the approach.
- Add or update tests for the behaviour you change.
- Start every new source file with this header:

  ```
  # SPDX-License-Identifier: AGPL-3.0-only
  # Copyright (C) 2026 GIGDATA LLC
  ```

- Do not include code copied from other projects unless its license is
  compatible with the AGPL-3.0-only, and say so in the pull request.
- Never include credentials, host names, IP addresses or other details of real
  systems in code, tests or fixtures.

## Reporting security problems

autohotfix changes software on production servers, so please do not report
security problems in public issues. Email security@autohotfix.com instead.
