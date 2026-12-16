#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Undoes the registry changes made by v5_l1.ps1, v5_l2.ps1, v5_bl.ps1 or v5_full.ps1.

.DESCRIPTION
    Reads the backup.csv written by a hardening run. Each value goes back to its earlier data
    and type; a value that did not exist before is deleted. Registry keys the hardening script
    created are left in place, empty. Services the script disabled get their earlier Start value
    back. Restart the computer afterwards.

.PARAMETER BackupCsv
    Path to backup.csv, e.g. C:\ProgramData\CIS-Win11-v5\20261216-101500\backup.csv

.EXAMPLE
    .\Restore-CISBackup.ps1 -BackupCsv 'C:\ProgramData\CIS-Win11-v5\20261216-101500\backup.csv' -WhatIf
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$BackupCsv
)

$rows = @(Import-Csv -LiteralPath $BackupCsv)
[array]::Reverse($rows)
$mounted = @{}     # hive file -> mount name ($null if it could not be loaded)
$stats = @{ Restored = 0; Deleted = 0; Failed = 0 }

function Get-HiveRoot {
    param($Row)
    if ($Row.Hive -eq 'HKLM') { return 'HKLM:' }
    if ($Row.Sid -and (Test-Path -LiteralPath "Registry::HKEY_USERS\$($Row.Sid)")) { return "Registry::HKEY_USERS\$($Row.Sid)" }
    if (-not $mounted.ContainsKey($Row.HiveFile)) {
        $name = "CISRestore_$($mounted.Count)"
        & reg.exe load "HKU\$name" $Row.HiveFile 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Could not load '$($Row.HiveFile)' - its values are skipped."
            $mounted[$Row.HiveFile] = $null
        }
        else {
            $mounted[$Row.HiveFile] = $name
        }
    }
    if ($mounted[$Row.HiveFile]) { return "Registry::HKEY_USERS\$($mounted[$Row.HiveFile])" }
    return $null
}

function ConvertTo-RegValue {
    param($Row)
    switch ($Row.Type) {
        'DWord'       { [int]$Row.Value }
        'QWord'       { [long]$Row.Value }
        'MultiString' { if ($Row.Value) { [string[]]($Row.Value -split "`n") } else { [string[]]@() } }
        'Binary'      { [byte[]]($Row.Value -split '(..)' -ne '' | ForEach-Object { [Convert]::ToByte($_, 16) }) }
        default       { [string]$Row.Value }
    }
}

try {
    foreach ($row in $rows) {
        $root = Get-HiveRoot $row
        if (-not $root) { $stats.Failed++; continue }
        $path = "$root\$($row.SubKey)"
        try {
            if ($row.Existed -eq 'True') {
                if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force -ErrorAction Stop | Out-Null }
                New-ItemProperty -LiteralPath $path -Name $row.Name -Value (ConvertTo-RegValue $row) `
                    -PropertyType $row.Type -Force -ErrorAction Stop | Out-Null
                $stats.Restored++
            }
            elseif ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path).GetValueNames() -contains $row.Name)) {
                Remove-ItemProperty -LiteralPath $path -Name $row.Name -Force -ErrorAction Stop
                $stats.Deleted++
            }
        }
        catch {
            Write-Warning "Failed to restore '$path\$($row.Name)': $($_.Exception.Message)"
            $stats.Failed++
        }
    }
}
finally {
    foreach ($name in $mounted.Values) {
        if (-not $name) { continue }
        [gc]::Collect(); [gc]::WaitForPendingFinalizers()
        & reg.exe unload "HKU\$name" 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not unload HKU\$name - unload it manually or restart." }
    }
}

Write-Host ("Restored: {0}  Deleted (did not exist before): {1}  Failed: {2}" -f $stats.Restored, $stats.Deleted, $stats.Failed)
Write-Host 'Restart the computer for the restored settings to take effect.'
