#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][string]$BackupPath,
    [string]$DataPath,
    [string]$ConfigPath,
    [switch]$Restore,
    [switch]$ServerStopped
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'WilAclCommon.ps1')

function Protect-InventoryBackupDirectory {
    param([string]$Path)
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $identities = @('S-1-5-32-544', 'S-1-5-18', ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value)
    foreach ($identity in $identities | Select-Object -Unique) {
        $sid = New-Object Security.Principal.SecurityIdentifier($identity)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Get-BackupRelativeTarget {
    param([string]$Root, [string]$RelativePath)
    if ([IO.Path]::IsPathRooted($RelativePath) -or $RelativePath.Contains(':') -or $RelativePath.Contains('\')) {
        throw 'Backup manifest contains an unsafe path.'
    }
    $parts = $RelativePath.Split('/')
    if ($parts -contains '..' -or $parts -contains '.' -or $parts -contains '') { throw 'Backup manifest contains an unsafe path.' }
    $base = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    $target = [IO.Path]::GetFullPath((Join-Path $base $RelativePath))
    if (-not $target.StartsWith($base + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Backup path escapes its root.' }
    return $target
}

function Get-InventoryBackupFiles {
    param([string]$Root)
    if (((Get-Item -LiteralPath $Root).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Backup does not follow reparse points.' }
    $directories = New-Object 'System.Collections.Generic.Queue[string]'
    $directories.Enqueue($Root)
    while ($directories.Count -gt 0) {
        foreach ($entry in Get-ChildItem -LiteralPath $directories.Dequeue() -Force) {
            if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Backup does not follow reparse points.' }
            if ($entry.PSIsContainer) { $directories.Enqueue($entry.FullName) } else { $entry }
        }
    }
}

function Test-InventoryBackup {
    param([string]$Root)
    $null = @(Get-InventoryBackupFiles -Root $Root)
    $manifestPath = Join-Path $Root 'manifest.json'
    if ((Get-Item -LiteralPath $manifestPath).Length -gt 16777216) { throw 'Backup manifest is too large.' }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.schemaVersion -ne 1) { throw 'Unsupported backup manifest version.' }
    $seen = @{}
    foreach ($entry in $manifest.files) {
        $target = Get-BackupRelativeTarget -Root $Root -RelativePath $entry.path
        if ($seen.ContainsKey($entry.path)) { throw 'Duplicate backup path.' }
        $seen[$entry.path] = $true
        if ($entry.path -ne 'config/server-config.json' -and -not $entry.path.StartsWith('data/', [StringComparison]::Ordinal)) { throw 'Unexpected backup path.' }
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw "Missing backup file: $($entry.path)" }
        if ((Get-Item -LiteralPath $target).Length -ne $entry.bytes -or (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $entry.sha256) {
            throw "Backup integrity check failed: $($entry.path)"
        }
    }
    if (-not $seen.ContainsKey('config/server-config.json')) { throw 'Backup has no server configuration.' }
    return $manifest
}

if ($MyInvocation.InvocationName -ne '.') {
    if (-not $ServerStopped) { throw 'Stop the server and specify -ServerStopped before backup or restore.' }
    if (-not $DataPath -or -not $ConfigPath) { throw 'DataPath and ConfigPath are required.' }
    $backupRoot = [IO.Path]::GetFullPath($BackupPath).TrimEnd('\')
    $dataRoot = [IO.Path]::GetFullPath($DataPath).TrimEnd('\')
    $configFile = [IO.Path]::GetFullPath($ConfigPath)
    if ($dataRoot -eq [IO.Path]::GetPathRoot($dataRoot).TrimEnd('\')) { throw 'DataPath must be a dedicated directory, not a drive root.' }
    if ($backupRoot -eq $dataRoot -or $backupRoot.StartsWith($dataRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $dataRoot.StartsWith($backupRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $configFile.StartsWith($backupRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $configFile.StartsWith($dataRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Backup and data/configuration paths must be separate.'
    }
    if ($Restore) {
        if ((Test-Path -LiteralPath $dataRoot) -or (Test-Path -LiteralPath $configFile)) { throw 'Restore requires new data and configuration destinations; existing paths are never overwritten.' }
        $manifest = Test-InventoryBackup -Root $backupRoot
        if (-not $PSCmdlet.ShouldProcess($dataRoot, 'Restore verified inventory data and configuration into new paths')) { return }
        New-Item -Path $dataRoot -ItemType Directory -Force | Out-Null
        Protect-InventoryBackupDirectory -Path $dataRoot
        foreach ($entry in $manifest.files) {
            $source = Get-BackupRelativeTarget -Root $backupRoot -RelativePath $entry.path
            $destination = if ($entry.path -eq 'config/server-config.json') { $configFile } else { Get-BackupRelativeTarget -Root $dataRoot -RelativePath $entry.path.Substring(5) }
            New-Item -Path (Split-Path -Parent $destination) -ItemType Directory -Force | Out-Null
            if ($entry.path -eq 'config/server-config.json') {
                [IO.File]::WriteAllText($destination, '')
                Set-RestrictedFileAcl -FilePath $destination -IncludeCurrentIdentity
                [IO.File]::WriteAllBytes($destination, [IO.File]::ReadAllBytes($source))
            }
            else { Copy-Item -LiteralPath $source -Destination $destination -ErrorAction Stop }
        }
        Write-Output 'Verified inventory backup restored into new paths. Keep the original installation until recovery is validated.'
    }
    else {
        if (Test-Path -LiteralPath $backupRoot) { throw 'BackupPath must be a new directory.' }
        if (-not (Test-Path -LiteralPath $dataRoot -PathType Container) -or -not (Test-Path -LiteralPath $configFile -PathType Leaf)) { throw 'Data directory and configuration file must exist.' }
        if (((Get-Item -LiteralPath $configFile).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Backup does not follow reparse points.' }
        $files = @(Get-InventoryBackupFiles -Root $dataRoot)
        if (-not $PSCmdlet.ShouldProcess($backupRoot, 'Create inventory backup containing reports and configuration, including protected secrets')) { return }
        New-Item -Path $backupRoot -ItemType Directory -Force | Out-Null
        Protect-InventoryBackupDirectory -Path $backupRoot
        New-Item -Path (Join-Path $backupRoot 'config') -ItemType Directory -Force | Out-Null
        New-Item -Path (Join-Path $backupRoot 'data') -ItemType Directory -Force | Out-Null
        $entries = @()
        $sources = @([pscustomobject]@{ FullName = $configFile; Relative = 'config/server-config.json' })
        foreach ($file in $files) { $sources += [pscustomobject]@{ FullName = $file.FullName; Relative = 'data/' + $file.FullName.Substring($dataRoot.Length + 1).Replace('\', '/') } }
        foreach ($source in $sources) {
            $destination = Get-BackupRelativeTarget -Root $backupRoot -RelativePath $source.Relative
            New-Item -Path (Split-Path -Parent $destination) -ItemType Directory -Force | Out-Null
            $before = (Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash
            Copy-Item -LiteralPath $source.FullName -Destination $destination -ErrorAction Stop
            $after = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
            if ($before -ne $after -or $before -ne (Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash) { throw 'A source changed during backup. Stop the server and create a new backup.' }
            $entries += [ordered]@{ path = $source.Relative; bytes = (Get-Item -LiteralPath $destination).Length; sha256 = $after }
        }
        [ordered]@{ schemaVersion = 1; projectVersion = '2.5.4'; createdAtUtc = [DateTime]::UtcNow.ToString('o'); files = $entries } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $backupRoot 'manifest.json') -Encoding UTF8
        $null = Test-InventoryBackup -Root $backupRoot
        Write-Output 'Inventory backup created and verified.'
    }
}
