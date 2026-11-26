<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# 0035 Kernel, bootloader and microcode are never in the automatic apt set;

Status: accepted · Area: F. OS packages

## Decision

Kernel, bootloader and microcode are never in the automatic apt set;. they are reboot work.

## Amendments

- 2026-11-25: DKMS module packages and linux-firmware are reboot work too (op). The patterns are `dkms`, `*-dkms` and `linux-firmware*`, beside `firmware-*` and `*-microcode`.
