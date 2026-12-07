#requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$release = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release -ErrorAction SilentlyContinue).Release
if (-not $release -or $release -lt 528040) { throw '.NET Framework 4.8 or later is required to build and run the server.' }

$projectRoot = Split-Path -Parent $PSScriptRoot
$serverDir = Join-Path -Path $PSScriptRoot -ChildPath 'server'
$serverSources = @(Get-ChildItem -Path $serverDir -Filter '*.cs' | ForEach-Object { $_.FullName })
if ($serverSources.Count -eq 0) {
    throw "No .cs files found in $serverDir - nothing to compile."
}

if (-not $OutputPath) {
    $OutputPath = Join-Path -Path $projectRoot -ChildPath 'build\WindowsInventoryLiteServer.exe'
}

$outputDirectory = Split-Path -Parent $OutputPath
if (-not (Test-Path -LiteralPath $outputDirectory)) {
    New-Item -Path $outputDirectory -ItemType Directory -Force | Out-Null
}

$compilerCandidates = @(
    (Join-Path -Path $env:WINDIR -ChildPath 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
)

$compiler = $null
foreach ($candidate in $compilerCandidates) {
    if (Test-Path -LiteralPath $candidate) {
        $compiler = $candidate
        break
    }
}

if (-not $compiler) {
    throw 'C# compiler was not found. Install .NET Framework 4.8 on the build host.'
}

# AdLookupService.cs's use of System.DirectoryServices.ActiveDirectory.Domain
# resolves via the C# compiler's default response file (csc.rsp), not an
# explicit /reference here - do not add one for it by bare filename, csc
# cannot locate that specific assembly that way in this environment and the
# build breaks with CS0006.
& $compiler `
    /nologo `
    /target:exe `
    /optimize+ `
    /out:$OutputPath `
    /reference:System.dll `
    /reference:System.Core.dll `
    /reference:System.ServiceProcess.dll `
    /reference:System.Web.Extensions.dll `
    $serverSources

if ($LASTEXITCODE -ne 0) {
    # Without this check a failed compile still printed "Server executable:
    # ..." and left a stale exe in place.
    throw "csc.exe failed with exit code $LASTEXITCODE - see errors above."
}

Write-Host "Server executable: $OutputPath"

# Keep the client executables in build\ fresh alongside the server on every
# build - New-ClientGpoPackage.ps1's own defaults look for exactly these two
# paths and skip rebuilding when they already exist, so this is what makes
# "just built the server" and "the deployed client package is current"
# stay in sync without a separate manual step to remember.
$clientNet35Path = Join-Path -Path $projectRoot -ChildPath 'build\WindowsInventoryLiteClient-net35.exe'
$clientNet40Path = Join-Path -Path $projectRoot -ChildPath 'build\WindowsInventoryLiteClient-net40.exe'
& (Join-Path -Path $PSScriptRoot -ChildPath 'Build-Client.ps1') -OutputPath $clientNet35Path -TargetFramework Net35
& (Join-Path -Path $PSScriptRoot -ChildPath 'Build-Client.ps1') -OutputPath $clientNet40Path -TargetFramework Net40
