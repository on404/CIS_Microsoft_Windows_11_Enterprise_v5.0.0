# CIS Microsoft Windows 11 Enterprise Benchmark v5 – Remediation Scripts

PowerShell scripts that apply the registry-based recommendations of the Center for Internet Security (CIS) Microsoft Windows 11 Enterprise Benchmark v5 to a Windows 11 computer. The included Excel file lists every key and value the scripts set.

## Table of Contents

- [Files](#files)
- [What is and isn't covered](#what-is-and-isnt-covered)
- [Requirements](#requirements)
- [Usage](#usage)
- [Parameters](#parameters)
- [Backup and restore](#backup-and-restore)
- [Warnings](#warnings)
- [Acknowledgments](#acknowledgments)

## Files

| File | Applies |
|---|---|
| `v5_l1.ps1` | Level 1 (L1) |
| `v5_l2.ps1` | Level 1 + Level 2 (L2 includes L1) |
| `v5_bl.ps1` | BitLocker (BL) profile only |
| `v5_full.ps1` | Everything: L1 + L2 + BL |
| `Restore-CISBackup.ps1` | Undoes a run, using the backup that run created |
| `CIS_Microsoft_Windows_11_Enterprise_Benchmark_v5.0.0.xlsx` | Reference list of all keys and values |

## What is and isn't covered

The scripts set **registry-based** recommendations: computer settings under `HKLM`, plus user settings for every user profile on the machine, including the Default profile so new users get them too.

**Not covered.** These sections are not stored as plain registry values, and need `secedit`, `auditpol`, Group Policy or Intune instead:

- Section 1 – Account Policies (password and lockout policy)
- Section 2.2 – User Rights Assignment
- Section 17 – Advanced Audit Policy Configuration

The BitLocker script sets BitLocker **policy** only. It does not encrypt any drive.

## Requirements

- Windows 11 Enterprise 25H2
- Windows PowerShell 5.1 or PowerShell 7+
- Run as Administrator (the scripts refuse to start otherwise)

## Usage

Open PowerShell **as Administrator** in the repository folder.

Preview the changes without making any:

```powershell
powershell -ExecutionPolicy Bypass -File .\v5_l1.ps1 -WhatIf
```

Apply Level 1 with your organization's logon notice:

```powershell
powershell -ExecutionPolicy Bypass -File .\v5_l1.ps1 `
    -LegalNoticeCaption "Authorized use only" `
    -LegalNoticeText "This system is for authorized users only. Activity may be monitored."
```

Add `-Verbose` to see each profile processed and each service skipped. **Restart the computer afterwards:** several settings, such as LSA protection and virtualization-based security, take effect only after a restart.

To run on another computer, copy the script there, or use `Invoke-Command -ComputerName PC01 -FilePath .\v5_l1.ps1`. Don't run L2 or Full this way (see [Warnings](#warnings)).

## Parameters

| Parameter | Scripts | Description |
|---|---|---|
| `-LegalNoticeCaption` | L1, L2, Full | Title of the message shown before sign-in |
| `-LegalNoticeText` | L1, L2, Full | Text of the message shown before sign-in. If either legal notice parameter is missing, both legal notice settings are skipped with a warning |
| `-OutputPath` | All | Folder for the log and backup. Default: `%ProgramData%\CIS-Win11-v5\<date-time>` |
| `-WhatIf` | All | Shows what would change, changes nothing |
| `-Verbose` | All | Shows more detail |

## Backup and restore

Every run writes two files to `-OutputPath`:

- `log.txt` – a transcript of the run
- `backup.csv` – every value as it was before the run

To undo a run:

```powershell
.\Restore-CISBackup.ps1 -BackupCsv "C:\ProgramData\CIS-Win11-v5\20261216-101500\backup.csv"
```

The restore script puts back each value that existed before and deletes each value that didn't. It leaves the (now empty) keys the hardening run created.

## Warnings

- **Test first.** Run the scripts on a test machine or VM before production.
- **Level 2 turns off remote access and sharing**, including WinRM, Remote Desktop, Remote Registry, the Server service (file sharing) and the Print Spooler. Running `v5_l2.ps1` or `v5_full.ps1` over a remote session can lock you out.
- **Domain-joined computers:** values under `...\Policies\...` are overwritten at the next Group Policy refresh if a GPO also configures them.
- Services that aren't installed (for example IIS or OpenSSH Server) are skipped, not created.

## Acknowledgments

- [Center for Internet Security (CIS)](https://www.cisecurity.org/) for the benchmarks.
- The open-source community for their contributions and support.
