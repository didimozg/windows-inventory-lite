# Parameters and configuration reference

Windows inventory branch: server 2.2.0 and Windows client 0.22.0. Build/install scripts target Windows PowerShell 5.1. Run service and firewall changes from an elevated shell.

## Deploy-ClientGpo.ps1

| Parameter | Declaration |
|---|---|
| `-ServerUrl` | `[string]$ServerUrl` |
| `-Token` | `[string]$Token` |
| `-EnrollmentToken` | `[string]$EnrollmentToken` |
| `-IntervalHours` | `[int]$IntervalHours = 6` |
| `-InstallPath` | `[string]$InstallPath` |
| `-PackageClientPath` | `[string]$PackageClientPath` |
| `-Force` | `[switch]$Force` |
| `-RequireHttpsSelfUpdate` | `[switch]$RequireHttpsSelfUpdate` |
| `-AllowHttpSelfUpdateFallback` | `[switch]$AllowHttpSelfUpdateFallback` |
| `-RequireSignedSelfUpdate` | `[switch]$RequireSignedSelfUpdate` |

## Build-Client.ps1

| Parameter | Declaration |
|---|---|
| `-OutputPath` | `[string]$OutputPath` |
| `-TargetFramework` | `[string]$TargetFramework = 'Net40'` |

## Build-InventoryIndex.ps1

| Parameter | Declaration |
|---|---|
| `-DropPath` | `[string]$DropPath = 'C:\ProgramData\WindowsInventoryLite\drop'` |
| `-DashboardDataPath` | `[string]$DashboardDataPath = 'C:\inetpub\WindowsInventoryLite\data'` |

## Build-Server.ps1

| Parameter | Declaration |
|---|---|
| `-OutputPath` | `[string]$OutputPath` |

## Collect-WindowsInventoryLite.ps1

| Parameter | Declaration |
|---|---|
| `-OutputPath` | `[string]$OutputPath` |
| `-ServerSharePath` | `[string]$ServerSharePath` |
| `-SkipSoftware` | `[switch]$SkipSoftware` |

## Install-Client.ps1

| Parameter | Declaration |
|---|---|
| `-ServerUrl` | `[string]$ServerUrl` |
| `-ServerSharePath` | `[string]$ServerSharePath` |
| `-Token` | `[string]$Token` |
| `-EnrollmentToken` | `[string]$EnrollmentToken` |
| `-IntervalHours` | `[int]$IntervalHours = 6` |
| `-InstallPath` | `[string]$InstallPath` |
| `-ClientExecutablePath` | `[string]$ClientExecutablePath` |
| `-NoRun` | `[switch]$NoRun` |
| `-RequireHttpsSelfUpdate` | `[switch]$RequireHttpsSelfUpdate` |
| `-AllowHttpSelfUpdateFallback` | `[switch]$AllowHttpSelfUpdateFallback` |
| `-RequireSignedSelfUpdate` | `[switch]$RequireSignedSelfUpdate` |

## Install-ClientWinRM.ps1

| Parameter | Declaration |
|---|---|
| `-ComputerName` | `[string[]]$ComputerName` |
| `-ServerUrl` | `[string]$ServerUrl` |
| `-Token` | `[string]$Token` |
| `-IntervalHours` | `[int]$IntervalHours = 6` |
| `-PackagePath` | `[string]$PackagePath` |
| `-RemotePackagePath` | `[string]$RemotePackagePath = 'C:\ProgramData\WindowsInventoryLite\WinRMDeploy'` |
| `-Credential` | `[System.Management.Automation.PSCredential]$Credential` |
| `-CredentialUsername` | `[string]$CredentialUsername` |
| `-CredentialPassword` | `[System.Security.SecureString]$CredentialPassword` |
| `-AddToTrustedHosts` | `[switch]$AddToTrustedHosts` |
| `-Force` | `[switch]$Force` |
| `-RequireHttpsSelfUpdate` | `[switch]$RequireHttpsSelfUpdate` |
| `-AllowHttpSelfUpdateFallback` | `[switch]$AllowHttpSelfUpdateFallback` |
| `-RequireSignedSelfUpdate` | `[switch]$RequireSignedSelfUpdate` |
| `-KeepRemotePackage` | `[switch]$KeepRemotePackage` |
| `-DeployPath` | `[string]$DeployPath` |
| `-ClientPath` | `[string]$ClientPath` |
| `-Url` | `[string]$Url` |
| `-Hours` | `[int]$Hours` |
| `-SharedToken` | `[string]$SharedToken` |
| `-ForceInstall` | `[bool]$ForceInstall` |
| `-RequireHttps` | `[bool]$RequireHttps` |
| `-AllowHttpFallback` | `[bool]$AllowHttpFallback` |
| `-RequireSigned` | `[bool]$RequireSigned` |
| `-Path` | `[string]$Path` |

## Install-Server.ps1

| Parameter | Declaration |
|---|---|
| `-ListenPrefix` | `[string]$ListenPrefix = 'http://+:8080/'` |
| `-DataPath` | `[string]$DataPath` |
| `-InstallPath` | `[string]$InstallPath` |
| `-ContentPath` | `[string]$ContentPath` |
| `-ClientPackagePath` | `[string]$ClientPackagePath` |
| `-ClientPackageSourcePath` | `[string]$ClientPackageSourcePath` |
| `-ConfigPath` | `[string]$ConfigPath` |
| `-ServerExecutablePath` | `[string]$ServerExecutablePath` |
| `-ClientNet35ExecutablePath` | `[string]$ClientNet35ExecutablePath` |
| `-ClientNet40ExecutablePath` | `[string]$ClientNet40ExecutablePath` |
| `-ClientServerUrl` | `[string]$ClientServerUrl` |
| `-ClientIntervalHours` | `[int]$ClientIntervalHours = 6` |
| `-PackageSharePath` | `[string]$PackageSharePath` |
| `-Token` | `[string]$Token` |
| `-EnrollmentToken` | `[string]$EnrollmentToken` |
| `-WebUsername` | `[string]$WebUsername` |
| `-WebPassword` | `[string]$WebPassword` |
| `-CertificateThumbprint` | `[string]$CertificateThumbprint` |
| `-CertificatePfxPath` | `[string]$CertificatePfxPath` |
| `-CertificatePfxPassword` | `[string]$CertificatePfxPassword` |
| `-UseHttps` | `[switch]$UseHttps` |
| `-HttpsPort` | `[int]$HttpsPort` |
| `-DisableHttp` | `[switch]$DisableHttp` |
| `-AdSyncEnabled` | `[switch]$AdSyncEnabled` |
| `-AdSyncMode` | `[string]$AdSyncMode = 'on-report'` |
| `-AdSyncIntervalHours` | `[int]$AdSyncIntervalHours = 24` |
| `-AdDomain` | `[string]$AdDomain` |
| `-AdUsername` | `[string]$AdUsername` |
| `-AdPassword` | `[string]$AdPassword` |
| `-DebugLogEnabled` | `[switch]$DebugLogEnabled` |
| `-DebugLogPath` | `[string]$DebugLogPath` |
| `-InstallLogRetentionDays` | `[int]$InstallLogRetentionDays` |
| `-OpenFirewall` | `[switch]$OpenFirewall` |
| `-NoRun` | `[switch]$NoRun` |

## New-ClientGpoPackage.ps1

| Parameter | Declaration |
|---|---|
| `-ServerUrl` | `[string]$ServerUrl` |
| `-Token` | `[string]$Token` |
| `-EnrollmentToken` | `[string]$EnrollmentToken` |
| `-IntervalHours` | `[int]$IntervalHours = 6` |
| `-OutputPath` | `[string]$OutputPath` |
| `-ClientNet35Path` | `[string]$ClientNet35Path` |
| `-ClientNet40Path` | `[string]$ClientNet40Path` |
| `-PackageSharePath` | `[string]$PackageSharePath` |

## Sign-ClientRelease.ps1

| Parameter | Declaration |
|---|---|
| `-BinaryPath` | `[string]$BinaryPath` |
| `-PrivateKeyPath` | `[string]$PrivateKeyPath` |

## Uninstall-Client.ps1

| Parameter | Declaration |
|---|---|
| `-InstallPath` | `[string]$InstallPath` |

## Uninstall-ClientWinRM.ps1

| Parameter | Declaration |
|---|---|
| `-ComputerName` | `[string[]]$ComputerName` |
| `-InstallPath` | `[string]$InstallPath = 'C:\ProgramData\WindowsInventoryLite\client-data'` |
| `-Credential` | `[System.Management.Automation.PSCredential]$Credential` |
| `-CredentialUsername` | `[string]$CredentialUsername` |
| `-CredentialPassword` | `[System.Security.SecureString]$CredentialPassword` |
| `-AddToTrustedHosts` | `[switch]$AddToTrustedHosts` |
| `-ServiceName` | `[string]$ServiceName` |
| `-ClientInstallPath` | `[string]$ClientInstallPath` |

## Uninstall-Server.ps1

| Parameter | Declaration |
|---|---|
| `-ConfigPath` | `[string]$ConfigPath` |
| `-RemoveData` | `[switch]$RemoveData` |

## Server configuration

`server-config.json` is written by the server installer and dashboard. Listener, certificate, authentication, token, AD, Windows inventory, Windows agent package/update and log-retention settings remain. Secrets are DPAPI-protected at rest; configuration files and service token environment values receive restricted ACLs. Retired feature keys are not read by the Windows-only runtime.

Use Settings to change inventory interval, stale threshold, USB display, AD mode/credentials/OUs, login lockout, session lifetime, token overlap and self-update. Agent package settings control the reporting URL, interval and enrollment/ingestion token mode in the generated GPO startup command. Existing client update schedules still support disabled, once and interval modes.

## Monitor pilot CLI

`WindowsInventoryLiteClient-net35.exe --monitor-pilot` and the net40 equivalent print monitor-only JSON to stdout without sending reports, changing service state or applying self-updates. This diagnostic mode runs before ordinary client option parsing. The pilot inspects both WMI and present-device registry EDID and includes per-source diagnostics. Exit 0: effective collection succeeded, including valid empty observations. Exit 2: partial/unavailable collection. See [monitor inventory](./monitor-inventory.md).

## Environment

The Windows agent accepts `WIL_INGESTION_TOKEN` and `WIL_ENROLLMENT_TOKEN`. Installer scripts persist these in the service environment rather than the process command line. No dotenv loader is included.

## Removal and migration

The server and client uninstall scripts protect shared installation roots and require explicit file-removal flags. Upgrading the server does not remove previously collected data directories. Old agent job polling settings have no effect in the Windows-only client.
