#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Applies the CIS Microsoft Windows 11 Enterprise Benchmark v5 Level 1 registry settings.

.DESCRIPTION
    Applies the registry-based Level 1 (L1) recommendations to the computer and to every
    user profile, including the Default profile used for new users.

    Every value is recorded before it is changed. The log and backup.csv go to -OutputPath;
    run Restore-CISBackup.ps1 with that backup.csv to undo the changes.

.PARAMETER LegalNoticeCaption
    Title of the message shown to users before they sign in.

.PARAMETER LegalNoticeText
    Text of the message shown to users before they sign in. If either legal notice
    parameter is missing, both legal notice settings are skipped with a warning.

.PARAMETER OutputPath
    Folder for the log and backup. Default: %ProgramData%\CIS-Win11-v5\<date-time>.

.EXAMPLE
    .\v5_l1.ps1 -WhatIf
    Shows what would change without changing anything.

.EXAMPLE
    .\v5_l1.ps1 -LegalNoticeCaption 'Authorized use only' -LegalNoticeText 'This system is for authorized users only...'
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$LegalNoticeCaption,
    [string]$LegalNoticeText,
    [string]$OutputPath = (Join-Path $env:ProgramData "CIS-Win11-v5\$(Get-Date -Format 'yyyyMMdd-HHmmss')")
)


##################################################  L1  ##################################################

$l1hklm= @{
    "HKLM\System\CurrentControlSet\Control\SAM" = @{
        "RelaxMinimumPasswordLengthLimits" = 1
        }

    "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" = @{
        "LimitBlankPasswordUse" = 1
        "SCENoApplyLegacyAuditPolicy" = 1
        "CrashOnAuditFail" = 0
        "LmCompatibilityLevel" = 5
        "ForceGuest" = 0
        "UseMachineId" = 1
        "RestrictAnonymousSAM" = 1
        "RestrictAnonymous" = 1
        "DisableDomainCreds" = 1
        "EveryoneIncludesAnonymous" = 0
        "restrictremotesam" = "O:BAG:BAD:(A;;RC;;;BA)"
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" = @{
        "RequireSignOrSeal" = 1
        "SealSecureChannel" = 1
        "SignSecureChannel" = 1
        "DisablePasswordChange" = 0
        "MaximumPasswordAge" = 30
        "RequireStrongKey" = 1
        }

    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" = @{
        "DontDisplayLastUserName" = 1
        "InactivityTimeoutSecs" = 900
        "LegalNoticeText" = $LegalNoticeText
        "LegalNoticeCaption" = $LegalNoticeCaption
        "EnableMPR" = 0
        "DisableAutomaticRestartSignOn" = 1
        "FilterAdministratorToken" = 1
        "ConsentPromptBehaviorAdmin" = 2
        "ConsentPromptBehaviorUser" = 0
        "EnableInstallerDetection" = 1
        "EnableSecureUIAPaths" = 1
        "EnableLUA" = 1
        "PromptOnSecureDesktop" = 1
        "EnableVirtualization" = 1
        "LocalAccountTokenFilterPolicy" = 0
        "MSAOptional" = 1
        }

    "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" = @{
        "PasswordExpiryWarning" = 14
        "ScRemoveOption" = "3"
        "AutoAdminLogon" = "0"
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" = @{  
        "RequireSecuritySignature" = 1
        "EnablePlainTextPassword" = 0
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters" = @{
        "AutoDisconnect" = 15
        "RequireSecuritySignature" = 1
        "enableforcedlogoff" = 1
        "SMBServerNameHardeningLevel" = 2
        "NullSessionPipes" = @()
        "RestrictNullSessAccess" = 1
        "NullSessionShares" = @()
        "SMB1" = 0
        }

    "HKLM\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths" = @{
        "Machine" = @("System\CurrentControlSet\Control\ProductOptions", "System\CurrentControlSet\Control\Server Applications", "Software\Microsoft\Windows NT\CurrentVersion")
        }

    "HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" = @{
        "AllowNullSessionFallback" = 0
        "NTLMMinClientSec" = 537395200
        "NTLMMinServerSec" = 537395200
        "AuditReceivingNTLMTraffic" = 2
        "RestrictSendingNTLMTraffic" = 1
        }

    "HKLM\SYSTEM\CurrentControlSet\Control\Lsa\pku2u" = @{
        "AllowOnlineID" = 0
        }

    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters" = @{
        "SupportedEncryptionTypes" = 2147483640
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\LDAP" = @{
        "LDAPClientConfidentiality" = 2
        "LDAPClientIntegrity" = 2
        }

    "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel" = @{
        "ObCaseInsensitive" = 1
        "DisableExceptionChainValidation" = 0
        }

    "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager" = @{
        "ProtectionMode" = 1
        "SafeDllSearchMode" = 1
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\Browser" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\IISADMIN" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\irmon" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\FTPSVC" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\sshd" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\RpcLocator" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\RemoteAccess" = @{
        "Start" = 4
        }
        
    "HKLM\SYSTEM\CurrentControlSet\Services\simptcp" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\sacsvr" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\SSDPSRV" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\upnphost" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\WMSvc" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\WMPNetworkSvc" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\icssvc" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\W3SVC" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\XboxGipSvc" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\XblAuthManager" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\XblGameSave" = @{
        "Start" = 4
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\XboxNetApiSvc" = @{
        "Start" = 4
        }

    "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile" = @{   
        "EnableFirewall" = 1
        "DefaultInboundAction" = 1
        "DisableNotifications" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging" = @{
        "LogFilePath" = "%SystemRoot%\System32\logfiles\firewall\domainfw.log"
        "LogFileSize" = 16384
        "LogDroppedPackets" = 1
        "LogSuccessfulConnections" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile" = @{
        "EnableFirewall" = 1
        "DefaultInboundAction" = 1
        "DisableNotifications" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging" = @{
        "LogFilePath" = "%SystemRoot%\System32\logfiles\firewall\privatefw.log"
        "LogFileSize" = 16384
        "LogDroppedPackets" = 1
        "LogSuccessfulConnections" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile" = @{
        "EnableFirewall" = 1
        "DefaultInboundAction" = 1
        "DisableNotifications" = 1
        "AllowLocalPolicyMerge" = 0
        "AllowLocalIPsecPolicyMerge" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging" = @{
        "LogFilePath" = "%SystemRoot%\System32\logfiles\firewall\publicfw.log"
        "LogFileSize" = 16384
        "LogDroppedPackets" = 1
        "LogSuccessfulConnections" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization" = @{
        "NoLockScreenCamera" = 1
        "NoLockScreenSlideshow" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\InputPersonalization" = @{
        "AllowInputPersonalization" = 0
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10" = @{
        "Start" = 4
        }

    "HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust\Config" = @{
        "EnableCertPaddingCheck" = 1
        }

    "HKLM\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config" = @{
        "EnableCertPaddingCheck" = 1
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" = @{
        "NodeType" = 2
        "NoNameReleaseOnDemand" = 1
        }

    "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" = @{
        "UseLogonCredential" = 0
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters" = @{
        "DisableIPSourceRouting" = 2
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" = @{
        "DisableIPSourceRouting" = 2
        "EnableICMPRedirect" = 0
        }

    "HKLM\SYSTEM\CurrentControlSet\Services\Eventlog\Security" = @{
        "WarningLevel" = 90
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" = @{
        "EnableMDNS" = 0
        "EnableNetbios" = 2
        "EnableMulticast" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer" = @{
        "AuditClientDoesNotSupportEncryption" = 1
        "AuditClientDoesNotSupportSigning" = 1
        "AuditInsecureGuestLogon" = 1
        "EnableAuthRateLimiter" = 1
        "MinSmb2Dialect" = 785
        "InvalidAuthenticationDelayTimeInMs" = 10000
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Bowser" = @{
        "EnableMailslots" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation" = @{
        "AuditInsecureGuestLogon" = 1
        "AuditServerDoesNotSupportEncryption" = 1
        "AuditServerDoesNotSupportSigning" = 1
        "AllowInsecureGuestAuth" = 0
        "MinSmb2Dialect" = 785
        "RequireEncryption" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider" = @{
        "EnableMailslots" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Network Connections" = @{ 
        "NC_AllowNetBridge_NLA" = 0
        "NC_ShowSharedAccessUI" = 0
        "NC_StdDomainUserSetLocation" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths" = @{
            "\\*\SYSVOL" = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1"
            "\\*\NETLOGON" = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1"
        }


    "HKLM\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy" = @{
        "fMinimizeConnections" = 3
        "fBlockNonDomain" = 1
        }

    "HKLM\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config" = @{
        "AutoConnectAllowedOEM" = 0
        }

    "HKLM\Software\Policies\Microsoft\Windows NT\Printers" = @{
        "RegisterSpoolerRemoteRpcEndPoint" = 2
        "RedirectionguardPolicy" = 1
        "DisableWebPnPDownload" = 1
        "CopyFilesPolicy" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC" = @{
        "RpcUseNamedPipeProtocol" = 0
        "RpcAuthentication" = 0
        "RpcProtocols" = 5
        "ForceKerberosForRpc" = 1
        "RpcTcpPort" = 0
        }

    "HKLM\SYSTEM\CurrentControlSet\Control\Print" = @{
        "RpcAuthnLevelPrivacyEnabled" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint" = @{
        "RestrictDriverInstallationToAdministrators" = 1
        "NoWarningNoElevationOnInstall" = 0
        "UpdatePromptSettings" = 0
        }

    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" = @{
        "ProcessCreationIncludeCmdLine_Enabled" = 1
        }

    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters" = @{
        "AllowEncryptionOracle" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation" = @{
        "AllowProtectedCreds" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" = @{
        "EnableVirtualizationBasedSecurity" = 1
        "RequirePlatformSecurityFeatures" = 3
        "HypervisorEnforcedCodeIntegrity" = 1
        "HVCIMATRequired" = 1
        "LsaCfgFlags" = 1
        "ConfigureSystemGuardLaunch" = 1
        "ConfigureKernelShadowStacksLaunch" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Device Metadata" = @{
        "PreventDeviceMetadataFromNetwork" = 1
        }

    "HKLM\SYSTEM\CurrentControlSet\Policies\EarlyLaunch" = @{
        "DriverLoadPolicy" = 3
        }

    "HKLM\SYSTEM\CurrentControlSet\Policies" = @{
        "ClfsAuthenticationChecking" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}" = @{
        "NoBackgroundPolicy" = 0
        "NoGPOListChanges" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" = @{
        "EnableCdp" = 0
        "AllowCustomSSPsAPs" = 0
        "RunAsPPL" = 1
        "BlockUserFromShowingAccountDetailsOnSignin" = 1
        "DontDisplayNetworkSelectionUI" = 1
        "DontEnumerateConnectedUsers" = 1
        "EnumerateLocalUsers" = 0
        "DisableLockScreenAppNotifications" = 1
        "BlockDomainPicturePassword" = 1
        "AllowDomainPINLogon" = 0
        "NoLocalPasswordResetQuestions" = 1
        "EnableSmartScreen" = 1
        "ShellSmartScreenLevel" = "Block"
        }

    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" = @{
        "NoWebServices" = 1
        "PreXPSP2ShellProtocolBehavior" = 0
        "NoAutorun" = 1
        "NoDriveTypeAutoRun" = 255
        }

    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS" = @{
        "BackupDirectory" = 2
        "PasswordExpirationProtectionEnabled" = 1
        "ADPasswordEncryptionEnabled" = 1
        "PasswordComplexity" = 8
        "PasswordLength" = 15
        "PasswordAgeDays" = 30
        "PostAuthenticationResetDelay" = 4
        "PostAuthenticationActions" = 11
        }


    "HKLM\SOFTWARE\Policies\Microsoft\Netlogon\Parameters" = @{
        "BlockNetbiosDiscovery" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9" = @{
        "DCSettingIndex" = 0
        "ACSettingIndex" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51" = @{
        "DCSettingIndex" = 1
        "ACSettingIndex" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" = @{
        "fAllowUnsolicited" = 0
        "fAllowToGetHelp" = 0
        "DisablePasswordSaving" = 1
        "fDisableCdm" = 1
        "fPromptForPassword" = 1
        "fEncryptRPCTraffic" = 1
        "SecurityLayer" = 2
        "UserAuthentication" = 1
        "MinEncryptionLevel" = 3
        "DeleteTempDirsOnExit" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Rpc" = @{
        "EnableAuthEpResolution" = 1 
        "RestrictRemoteClients" = 1
        }

    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SAM" = @{
        "SamrChangeUserPasswordApiPolicy" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient" = @{
        "Enabled" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpServer" = @{
        "Enabled" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Sudo" = @{
        "Enabled" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx" = @{
        "DisablePerUserUnsignedPackagesByDefault" = 1
        "BlockNonAdminUserInstall" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy" = @{
        "LetAppsActivateWithVoiceAboveLock" = 2
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer" = @{
        "NoAutoplayfornonVolume" = 1
        "NoDataExecutionPrevention" = 0
        "DisableMotWOnInsecurePathCopy" = 0
        "NoHeapTerminationOnCorruption" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures" = @{
        "EnhancedAntiSpoofing" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent" = @{
        "DisableConsumerAccountStateContent" = 1
        "DisableWindowsConsumerFeatures" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Connect" = @{
        "RequirePinForPairing" = 2
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\CredUI" = @{
        "DisablePasswordReveal" = 1
        }

    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI" = @{
        "EnumerateAdministrators" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection" = @{
        "AllowTelemetry" = 0
        "DoNotShowFeedbackNotifications" = 1
        "EnableOneSettingsAuditing" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization" = @{
        "DODownloadMode" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller" = @{
        "EnableExperimentalFeatures" = 0
        "EnableHashOverride" = 0
        "EnableLocalArchiveMalwareScanOverride" = 0
        "EnableBypassCertificatePinningForMicrosoftStore" = 0
        "EnableMSAppInstallerProtocol" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application" = @{
        "Retention" = "0"
        "MaxSize" = 32768
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security" = @{
        "Retention" = "0"
        "MaxSize" = 196608
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup" = @{
        "Retention" = "0" 
        "MaxSize" = 32768
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System" = @{
        "Retention" = "0"
        "MaxSize" = 32768
        }


    "HKLM\SOFTWARE\Policies\Microsoft\MicrosoftAccount" = @{
        "DisableUserAuth" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Features" = @{
        "PassiveRemediation" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet" = @{
        "LocalSettingOverrideSpynetReporting" = 0
        "SpynetReporting" = 2
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR" = @{
        "ExploitGuard_ASR_Rules" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules" = @{
        "26190899-1602-49e8-8b27-eb1d0a1ce869" = "1"
        "3b576869-a4ec-4529-8536-b80a7769e899" = "1"
        "56a863a9-875e-4185-98a7-b882c64b5ce5" = "1" 
        "5beb7efe-fd9a-4556-801d-275e5ffc04cc" = "1" 
        "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84" = "1" 
        "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c" = "1" 
        "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b" = "1" 
        "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2" = "1" 
        "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4" = "1" 
        "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550" = "1" 
        "d3e037e1-3eb8-44c8-a917-57927947596d" = "1" 
        "d4f940ab-401b-4efc-aadc-ad5f3c50688a" = "1" 
        "e6db77e5-3df2-4cf1-b95a-636979351e5b" = "1"
        }

    "HKLM\SOFTWARE\Policies\Microsoft\windows Defender\Windows Defender Exploit Guard\Network Protection" = @{
        "EnableNetworkProtection" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine" = @{
        "EnableFileHashComputation" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" = @{
        "OobeEnableRtpAndSigUpdate" = 1
        "DisableIOAVProtection" = 0
        "DisableRealtimeMonitoring" = 0
        "DisableBehaviorMonitoring" = 0
        "DisableScriptScanning" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\Brute Force Protection" = @{
        "BruteForceProtectionConfiguredState" = 2
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan" = @{
        "QuickScanIncludeExclusions" = 1
        "DisablePackedExeScanning" = 0
        "DisableRemovableDriveScanning" = 0
        "DaysUntilAggressiveCatchupQuickScan" = 7
        "DisableEmailScanning" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" = @{
        "PUAProtection" = 1
        "HideExclusionsFromLocalUsers" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\AppHVSI" = @{
        "AuditApplicationGuard" = 1
        "AllowCameraMicrophoneRedirection" = 0
        "AllowPersistence" = 0
        "SaveFilesToHost" = 0
        "AppHVSIClipboardSettings" = 1
        "AllowAppHVSI_ProviderSet" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds" = @{
        "DisableEnclosureDownload" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search" = @{
        "AllowCortana" = 0
        "AllowCortanaAboveLock" = 0
        "AllowIndexingEncryptedStoresOrItems" = 0
        "AllowSearchToUseLocation" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\WindowsStore" = @{
        "AutoDownload" = 4
        "DisableOSUpgrade" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" = @{
        "AllowRecallEnablement" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\WTDS\Components" = @{
        "CaptureThreatWindow" = 1
        "NotifyMalicious" = 1
        "NotifyPasswordReuse" = 1
        "NotifyUnsafeApp" = 1
        "ServiceEnabled" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR" = @{
        "AllowGameDVR" = 0
        }

    "HKLM\SOFTWARE\Microsoft\Policies\PassportForWork\Biometrics" = @{
        "EnableESSwithSupportedPeripherals" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace" = @{
        "AllowWindowsInkWorkspace" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer" = @{
        "EnableUserControl" = 0
        "AlwaysInstallElevated" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client" = @{
        "AllowBasic" = 0
        "AllowUnencryptedTraffic" = 0
        "AllowDigest" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service" = @{
        "AllowBasic" = 0
        "AllowUnencryptedTraffic" = 0
        "DisableRunAs" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\Sandbox" = @{
        "AllowClipboardRedirection" = 0
        "AllowNetworking" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\App and Browser protection" = @{
        "DisallowExploitProtectionOverride" = 1
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" = @{
        "NoAutoRebootWithLoggedOnUsers" = 0
        "NoAutoUpdate" = 0
        "ScheduledInstallDay" = 0
        }

    "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" = @{
        "AllowTemporaryEnterpriseFeatureControl" = 0
        "SetDisablePauseUXAccess" = 1
        "ManagePreviewBuildsPolicyValue" = 1
        "DeferQualityUpdates" = 1
        "DeferQualityUpdatesPeriodInDays" = 0
        "SetAllowOptionalContent" = 0
        }

    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp" = @{
        "DisableWpad" = 1
        }

    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" = @{
        "DisableProxyAuthenticationSchemes" = 256
        }
}


$l1hku= @{
    "HKU\[USER SID]\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications" = @{
        "NoToastApplicationNotificationOnLockScreen" = 1
        }

    "HKU\[USER SID]\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments" = @{
        "SaveZoneInformation" = 2
        "ScanWithAntiVirus" = 3
        }

    "HKU\[USER SID]\Software\Policies\Microsoft\Windows\CloudContent" = @{
        "ConfigureWindowsSpotlight" = 2
        "DisableThirdPartySuggestions" = 1
        "DisableSpotlightCollectionOnDesktop" = 1
        }

    "HKU\[USER SID]\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" = @{
        "NoInplaceSharing" = 1
        }
}


$l1hklm_del= @{
    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" = @(
        "DisableBkGndGroupPolicy"
    )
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

$legalKey = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
if ([string]::IsNullOrWhiteSpace($LegalNoticeCaption) -or [string]::IsNullOrWhiteSpace($LegalNoticeText)) {
    Write-Warning 'No -LegalNoticeCaption / -LegalNoticeText given: the logon legal notice settings are skipped.'
    $l1hklm[$legalKey].Remove('LegalNoticeCaption')
    $l1hklm[$legalKey].Remove('LegalNoticeText')
}

Start-CISRun
try {
    Set-RegistryKeys -Table $l1hklm
    Set-UserRegistryKeys -Tables $l1hku
    Remove-RegistryKeys -Table $l1hklm_del
}
finally {
    Stop-CISRun
}
