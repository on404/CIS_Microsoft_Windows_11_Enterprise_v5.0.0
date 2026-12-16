#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Applies the CIS Microsoft Windows 11 Enterprise Benchmark v5 BitLocker (BL) registry settings.

.DESCRIPTION
    Applies the registry-based BitLocker (BL) profile recommendations: BitLocker policy,
    device installation restrictions and Kernel DMA protection.
    It configures BitLocker policy only; it does not turn on encryption.

    Every value is recorded before it is changed. The log and backup.csv go to -OutputPath;
    run Restore-CISBackup.ps1 with that backup.csv to undo the changes.

.PARAMETER OutputPath
    Folder for the log and backup. Default: %ProgramData%\CIS-Win11-v5\<date-time>.

.EXAMPLE
    .\v5_bl.ps1 -WhatIf
    Shows what would change without changing anything.

.EXAMPLE
    .\v5_bl.ps1
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$OutputPath = (Join-Path $env:ProgramData "CIS-Win11-v5\$(Get-Date -Format 'yyyyMMdd-HHmmss')")
)


##################################################  BL  ##################################################

$bl= @{
    "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions" = @{
        "DenyDeviceClasses" = 1
        "DenyDeviceClassesRetroactive" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions\DenyDeviceClasses" = @{
                "1" = "{d48179be-ec20-11d1-b6b8-00c04fa372a7}"
        "2" = "{7ebefbc0-3200-11d2-b4c2-00a0C9697d07}"
        "3" = "{c06ff265-ae09-48f0-812c-16753d7cba83}"
        "4" = "{6bdd1fc1-810f-11d0-bec7-08002be2092f}"
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection" = @{
        "DeviceEnumerationPolicy" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\abfc2519-3608-4c2a-94ea-171b0ed546ab" = @{
        "DCSettingIndex" = 0
        "ACSettingIndex" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\FVE" = @{
        "FDVDiscoveryVolumeType" = ""
        "FDVRecovery" = 1
        "FDVManageDRA" = 1
        "FDVRecoveryPassword" = 1
        "FDVRecoveryKey" = 1
        "FDVHideRecoveryPage" = 1
        "FDVActiveDirectoryBackup" = 0
        "FDVActiveDirectoryInfoToStore" = 1
        "FDVRequireActiveDirectoryBackup" = 0
        "FDVHardwareEncryption" = 0
        "FDVPassphrase" = 0
        "FDVAllowUserCert" = 1
        "FDVEnforceUserCert" = 1
        "UseEnhancedPin" = 1
        "OSAllowSecureBootForIntegrity" = 1
        "OSRecovery" = 1
        "OSManageDRA" = 0
        "OSRecoveryPassword" = 1
        "OSRecoveryKey" = 0
        "OSHideRecoveryPage" = 1
        "OSActiveDirectoryBackup" = 1
        "OSActiveDirectoryInfoToStore" = 1
        "OSRequireActiveDirectoryBackup" = 1
        "OSHardwareEncryption" = 0
        "RDVDiscoveryVolumeType" = ""
        "RDVRecovery" = 1
        "RDVManageDRA" = 1
        "RDVRecoveryPassword" = 0
        "RDVRecoveryKey" = 0
        "RDVHideRecoveryPage" = 1
        "RDVActiveDirectoryBackup" = 0
        "RDVActiveDirectoryInfoToStore" = 1
        "RDVRequireActiveDirectoryBackup" = 0
        "RDVHardwareEncryption" = 0
        "RDVPassphrase" = 0
        "RDVAllowUserCert" = 1
        "RDVEnforceUserCert" = 1
        "RDVDenyCrossOrg" = 0
        }

    "HKLM\SYSTEM\CurrentControlSet\Policies\Microsoft\FVE" = @{
        "RDVDenyWriteAccess" = 1
        }
}


############################################  Apply Functions  ###########################################

$script:Stats  = @{ Set = 0; Removed = 0; Skipped = 0; Failed = 0 }
$script:Backup = [System.Collections.Generic.List[object]]::new()
$script:BackedUp = @{}

function Get-RegType {
    param($Value)
    if ($Value -is [int])       { 'DWord' }
    elseif ($Value -is [long])  { 'QWord' }
    elseif ($Value -is [array]) { 'MultiString' }
    else                        { 'String' }
}

# Records the value as it was before this script touched it, so Restore-CISBackup.ps1 can undo the change.
function Save-OldValue {
    param([string]$Path, [string]$Name, [hashtable]$Origin)

    $id = "$($Origin.Hive)|$($Origin.Sid)|$($Origin.HiveFile)|$($Origin.SubKey)|$Name".ToLower()
    if ($script:BackedUp.ContainsKey($id)) { return }
    $script:BackedUp[$id] = $true

    $existed = $false; $kind = $null; $old = $null
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($key -and ($key.GetValueNames() -contains $Name)) {
        $existed = $true
        $kind = $key.GetValueKind($Name).ToString()
        $old  = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
        if ($old -is [byte[]])  { $old = ($old | ForEach-Object { $_.ToString('x2') }) -join '' }
        elseif ($old -is [array]) { $old = $old -join "`n" }
    }
    $script:Backup.Add([pscustomobject]@{
        Hive     = $Origin.Hive
        Sid      = $Origin.Sid
        HiveFile = $Origin.HiveFile
        SubKey   = $Origin.SubKey
        Name     = $Name
        Existed  = $existed
        Type     = $kind
        Value    = $old
    })
}

function Set-RegistryValues {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Values,
        [Parameter(Mandatory = $true)][hashtable]$Origin
    )

    # Only disable services/drivers that are installed; never create empty service keys.
    if ($Path -match '\\Services\\([^\\]+)$' -and $Values.Contains('Start') -and -not (Test-Path -LiteralPath $Path)) {
        Write-Verbose "Service '$($Matches[1])' is not installed - skipped."
        $script:Stats.Skipped += $Values.Count
        return
    }

    if (-not (Test-Path -LiteralPath $Path)) {
        if ($WhatIfPreference) {
            foreach ($name in $Values.Keys) { Write-Host "What if: Create '$Path' and set '$name' = '$($Values[$name])'" }
            return
        }
        try {
            New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
        }
        catch {
            Write-Warning "Cannot create key '$Path': $($_.Exception.Message)"
            $script:Stats.Failed += $Values.Count
            return
        }
    }

    foreach ($name in $Values.Keys) {
        $value = $Values[$name]
        $type  = Get-RegType $value
        if ($type -eq 'MultiString') { $value = [string[]]$value }
        try {
            if (-not $WhatIfPreference) { Save-OldValue -Path $Path -Name $name -Origin $Origin }
            # New-ItemProperty -Force also corrects the value type if it already exists with the wrong one.
            New-ItemProperty -LiteralPath $Path -Name $name -Value $value -PropertyType $type -Force -ErrorAction Stop | Out-Null
            $script:Stats.Set++
        }
        catch {
            Write-Warning "Failed to set '$Path\$name': $($_.Exception.Message)"
            $script:Stats.Failed++
        }
    }
}

function Set-RegistryKeys {
    param([Parameter(Mandatory = $true)][hashtable]$Table)

    foreach ($key in $Table.Keys) {
        $subKey = $key -replace '(?i)^HKLM\\', ''
        Set-RegistryValues -Path "HKLM:\$subKey" -Values $Table[$key] -Origin @{ Hive = 'HKLM'; Sid = $null; HiveFile = $null; SubKey = $subKey }
    }
}

function Remove-RegistryKeys {
    param([Parameter(Mandatory = $true)][hashtable]$Table)

    foreach ($key in $Table.Keys) {
        $subKey = $key -replace '(?i)^HKLM\\', ''
        $path = "HKLM:\$subKey"
        if (-not (Test-Path -LiteralPath $path)) { continue }
        foreach ($name in $Table[$key]) {
            if (-not ((Get-Item -LiteralPath $path).GetValueNames() -contains $name)) { continue }
            try {
                if (-not $WhatIfPreference) {
                    Save-OldValue -Path $path -Name $name -Origin @{ Hive = 'HKLM'; Sid = $null; HiveFile = $null; SubKey = $subKey }
                }
                Remove-ItemProperty -LiteralPath $path -Name $name -Force -ErrorAction Stop
                $script:Stats.Removed++
            }
            catch {
                Write-Warning "Failed to delete '$path\$name': $($_.Exception.Message)"
                $script:Stats.Failed++
            }
        }
    }
}

# Every local and Entra ID user profile, plus the Default profile so that new users get the settings too.
function Get-UserHives {
    $profileList = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    Get-ChildItem -LiteralPath $profileList |
        Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } |
        ForEach-Object {
            [pscustomobject]@{
                Label  = $_.PSChildName
                Sid    = $_.PSChildName
                NtUser = [System.IO.Path]::Combine([string]$_.GetValue('ProfileImagePath'), 'NTUSER.DAT')
            }
        }

    $defaultDir = (Get-ItemProperty -LiteralPath $profileList -Name Default).Default
    [pscustomobject]@{
        Label  = 'Default profile (new users)'
        Sid    = $null
        NtUser = [System.IO.Path]::Combine([string]$defaultDir, 'NTUSER.DAT')
    }
}

function Set-UserRegistryKeys {
    param([Parameter(Mandatory = $true)][hashtable[]]$Tables)

    foreach ($hive in Get-UserHives) {
        $mountName = $null
        if ($hive.Sid -and (Test-Path -LiteralPath "Registry::HKEY_USERS\$($hive.Sid)")) {
            $root = "HKEY_USERS\$($hive.Sid)"            # user is logged on: hive already loaded
        }
        elseif (Test-Path -LiteralPath $hive.NtUser) {
            if ($WhatIfPreference) { Write-Host "What if: Load '$($hive.NtUser)' and apply user settings"; continue }
            $mountName = 'CIS_' + ($(if ($hive.Sid) { $hive.Sid } else { 'Default' }))
            & reg.exe load "HKU\$mountName" $hive.NtUser 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { Write-Warning "Could not load hive for $($hive.Label) ($($hive.NtUser)) - skipped."; continue }
            $root = "HKEY_USERS\$mountName"
        }
        else {
            continue
        }

        try {
            Write-Verbose "Applying user settings to $($hive.Label)"
            foreach ($table in $Tables) {
                foreach ($key in $table.Keys) {
                    $subKey = $key -replace '(?i)^HKU\\\[USER SID\]\\', ''
                    Set-RegistryValues -Path "Registry::$root\$subKey" -Values $table[$key] `
                        -Origin @{ Hive = 'HKU'; Sid = $hive.Sid; HiveFile = $hive.NtUser; SubKey = $subKey }
                }
            }
        }
        finally {
            if ($mountName) {
                [gc]::Collect(); [gc]::WaitForPendingFinalizers()
                & reg.exe unload "HKU\$mountName" 2>&1 | Out-Null
                if ($LASTEXITCODE -ne 0) { Write-Warning "Could not unload HKU\$mountName - unload it manually or restart." }
            }
        }
    }
}

function Start-CISRun {
    if ($WhatIfPreference) { return }
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    Start-Transcript -Path (Join-Path $OutputPath 'log.txt') | Out-Null
}

function Stop-CISRun {
    if (-not $WhatIfPreference) {
        $csv = Join-Path $OutputPath 'backup.csv'
        $script:Backup | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    }
    Write-Host ''
    if ($WhatIfPreference) { Write-Host 'What-if run: nothing was changed. Counts below are what would happen.' }
    Write-Host ("Done. Set: {0}  Removed: {1}  Skipped (not installed): {2}  Failed: {3}" -f `
        $script:Stats.Set, $script:Stats.Removed, $script:Stats.Skipped, $script:Stats.Failed)
    if (-not $WhatIfPreference) {
        Write-Host "Log and backup: $OutputPath"
        Write-Host "To undo: .\Restore-CISBackup.ps1 -BackupCsv '$csv'"
        Write-Host 'Restart the computer for all settings to take effect.'
        Stop-Transcript | Out-Null
    }
}

###############################################  Set Keys  ###############################################

Start-CISRun
try {
    Set-RegistryKeys -Table $bl
}
finally {
    Stop-CISRun
}
