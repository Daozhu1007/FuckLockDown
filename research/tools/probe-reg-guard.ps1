param(
    [Parameter(Mandatory=$true)][ValidateSet('snapshot','restore')][string]$Mode,
    [Parameter(Mandatory=$true)][string]$Stamp,
    [string]$OutputDirectory = (Get-Location).Path
)

# Registry guard for runtime probes. Snapshot covers the HKCU keys an
# unelevated browser can touch; HKLM keys are recorded for comparison.
# The output path is caller-selected so the script is not tied to one workspace.

$ErrorActionPreference = 'Continue'

$keys = @(
    @{ Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System'; Names=@('DisableTaskMgr','HideFastUserSwitching','NoClose','NoLogOff','DisableLockWorkstation') },
    @{ Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Names=@('NoClose','NoLogOff','NoChangeStartMenu','NoDriveTypeAutoRun') },
    @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System'; Names=@('DisableTaskMgr','HideFastUserSwitching') },
    @{ Path='HKLM:\SOFTWARE\Microsoft\Windows Media Foundation\Platform'; Names=@('EnableFrameServerMode') },
    @{ Path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe'; Names=@('Debugger') }
)

$file = Join-Path $OutputDirectory "probe-reg-$Stamp.json"

if ($Mode -eq 'snapshot') {
    $out = @()
    foreach ($k in $keys) {
        foreach ($n in $k.Names) {
            $present = $false; $value = $null
            if (Test-Path $k.Path) {
                $v = Get-ItemProperty -Path $k.Path -Name $n -ErrorAction SilentlyContinue
                if ($null -ne $v) { $present = $true; $value = $v.$n }
            }
            $out += [pscustomobject]@{ Path=$k.Path; Name=$n; Present=$present; Value=$value }
        }
    }
    $svc = sc.exe qc wuauserv | Out-String
    $out += [pscustomobject]@{ Path='wuauserv-starttype'; Name='qc'; Present=$true; Value=$svc }
    $out | ConvertTo-Json -Depth 3 | Set-Content -Path $file -Encoding UTF8
    Write-Output "snapshot written: $file"
}

if ($Mode -eq 'restore') {
    $before = Get-Content $file -Raw | ConvertFrom-Json
    $changes = @()
    foreach ($entry in $before) {
        if ($entry.Path -eq 'wuauserv-starttype') { continue }
        $now = $null
        if (Test-Path $entry.Path) {
            $v = Get-ItemProperty -Path $entry.Path -Name $entry.Name -ErrorAction SilentlyContinue
            if ($null -ne $v) { $now = $v.($entry.Name) }
        }
        $existsNow = $null -ne $now
        if ($entry.Present -and -not $existsNow) {
            Set-ItemProperty -Path $entry.Path -Name $entry.Name -Value $entry.Value -Type DWord -ErrorAction SilentlyContinue
            $changes += "restored $($entry.Path)\$($entry.Name) = $($entry.Value)"
        } elseif (-not $entry.Present -and $existsNow) {
            Remove-ItemProperty -Path $entry.Path -Name $entry.Name -ErrorAction SilentlyContinue
            $changes += "removed $($entry.Path)\$($entry.Name) (was absent before)"
        }
    }
    if ($changes.Count -eq 0) { Write-Output 'restore: no policy drift detected' }
    else { $changes | ForEach-Object { Write-Output $_ } }
}
