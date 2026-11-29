# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The constant PowerShell scripts the Hyper-V backend runs (decisions 0043, 0051). EXPERIMENTAL.

Each script is a fixed string. Inputs arrive ONLY as JSON on stdin (`$in`); no value is ever put
into a script's text. Each script sets $ErrorActionPreference = 'Stop', wraps its body in
try/catch, and writes exactly one compressed JSON line: {"ok": true, ...} or
{"ok": false, "error": "..."}. Cmdlets are module-qualified (Hyper-V\\, Storage\\) so another
module's Get-VM can never answer. The VM is found by listing every VM and matching VMId, so "not
found" is a positive answer (found=false) rather than an error that might mean anything else.

Size: Windows OpenSSH may run the remote command through cmd.exe, whose command line is capped at
8191 characters; the base64 of a UTF-16LE script is ~2.7x its length, so each script stays short.
"""

from collections.abc import Mapping
from types import MappingProxyType

_HEAD = r"""$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
  [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
  $in = [Console]::In.ReadToEnd() | ConvertFrom-Json
  $id = [guid][string]$in.vm
  $vms = @(Hyper-V\Get-VM | Where-Object { $_.VMId -eq $id })
  if ($vms.Count -gt 1) { throw 'more than one VM has this VMId' }
  if ($vms.Count -eq 0) { $out = @{ found = $false } } else {
    $vm = $vms[0]
"""

_TAIL = r"""  }
  $out['ok'] = $true
} catch {
  $out = @{ ok = $false; error = [string]$_.Exception.Message }
}
$out | ConvertTo-Json -Compress -Depth 6
"""

# Exactly one checkpoint named $in.name (case-sensitive, no wildcards), else an error.
_ONE = r"""    $n = [string]$in.name
    $m = @(Hyper-V\Get-VMSnapshot -VM $vm | Where-Object { $_.Name -ceq $n })
    if ($m.Count -ne 1) { throw ('expected one checkpoint with that name, found ' + $m.Count) }
"""

# A checkpoint writes its .avhdx beside each PARENT VHD (and grows it there); SnapshotFileLocation
# holds only the .vmcx/.vmgs/.vmrs files. So every VHD reports its own volume and free space.
# Size is the VHD's virtual size: FileSize would measure only the newest .avhdx of a chain.
_GUEST = r"""    $loc = [string]$vm.SnapshotFileLocation
    $disks = @(Hyper-V\Get-VMHardDiskDrive -VM $vm | ForEach-Object {
      if ($null -ne $_.DiskNumber -or -not $_.Path) {
        @{ path = [string]$_.Path; passthrough = $true }
      } else {
        $v = Hyper-V\Get-VHD -Path $_.Path
        $dv = Storage\Get-Volume -FilePath $_.Path
        @{ path = [string]$_.Path; passthrough = $false; size = [int64]$v.Size
          volume = [string]$dv.UniqueId; volume_free = [int64]$dv.SizeRemaining }
      }
    })
    $nics = @(Hyper-V\Get-VMNetworkAdapter -VM $vm | ForEach-Object { [string]$_.MacAddress })
    $vol = Storage\Get-Volume -FilePath $loc
    $out = @{ found = $true; state = [string]$vm.State; snapshot_location = $loc
      snapshot_volume = [string]$vol.UniqueId; macs = $nics; disks = $disks
      free = [int64]$vol.SizeRemaining }
"""

# The VM's own checkpoint type (Production/Standard) is left as configured (0051 rule 3).
_CHECKPOINT = r"""    $cp = Hyper-V\Checkpoint-VM -VM $vm -SnapshotName ([string]$in.name) -Passthru
    $out = @{ found = $true; name = [string]$cp.Name; id = [string]$cp.Id }
"""

_LIST = r"""    $snaps = @(Hyper-V\Get-VMSnapshot -VM $vm | ForEach-Object {
      @{ name = [string]$_.Name; id = [string]$_.Id }
    })
    $out = @{ found = $true; state = [string]$vm.State; snapshots = $snaps }
"""

# Remove-VMSnapshot without -IncludeAllChildSnapshots removes only this checkpoint.
_REMOVE = (
    _ONE
    + r"""    Hyper-V\Remove-VMSnapshot -VMSnapshot $m[0] -Confirm:$false
    $out = @{ found = $true; removed = 1 }
"""
)

_RESTORE = (
    r"""    $was = ([string]$vm.State -eq 'Running')
"""
    + _ONE
    + r"""    Hyper-V\Restore-VMSnapshot -VMSnapshot $m[0] -Confirm:$false
    $started = $false
    $vm = Hyper-V\Get-VM -Id $vm.VMId
    if ($was -and [string]$vm.State -ne 'Running') {
      Hyper-V\Start-VM -VM $vm
      $started = $true
      $vm = Hyper-V\Get-VM -Id $vm.VMId
    }
    $out = @{ found = $true; was_running = $was; started = $started; state = [string]$vm.State }
"""
)

# Every VM, read-only (0055). The stdin document is read but no value is used: it is a complete
# script, not _HEAD + body.
_LIST_VMS = r"""$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
  [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
  $in = [Console]::In.ReadToEnd() | ConvertFrom-Json
  $vms = @(Hyper-V\Get-VM | ForEach-Object {
    $nics = @(Hyper-V\Get-VMNetworkAdapter -VM $_)
    @{ id = ([string]$_.VMId).ToLowerInvariant(); name = [string]$_.Name; state = [string]$_.State
      macs = @($nics | ForEach-Object { [string]$_.MacAddress })
      ips = @($nics | ForEach-Object { $_.IPAddresses } | ForEach-Object { [string]$_ }) }
  })
  $out = @{ ok = $true; vms = $vms }
} catch {
  $out = @{ ok = $false; error = [string]$_.Exception.Message }
}
$out | ConvertTo-Json -Compress -Depth 6
"""

SCRIPTS: Mapping[str, str] = MappingProxyType(
    {
        sid: _HEAD + body + _TAIL
        for sid, body in (
            ("guest", _GUEST),
            ("checkpoint", _CHECKPOINT),
            ("list", _LIST),
            ("remove", _REMOVE),
            ("restore", _RESTORE),
        )
    }
    | {"list_vms": _LIST_VMS}
)
