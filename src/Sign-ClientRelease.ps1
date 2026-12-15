#requires -Version 2.0

<#
.SYNOPSIS
Creates a detached RSA/SHA256 signature for a built Windows agent executable.
.DESCRIPTION
Sign each Net35 and Net40 build before deploying it to the agent package directory.
Keep the private key outside the repository. See docs/self-update-signing.md.
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$BinaryPath,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$PrivateKeyPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $BinaryPath)) {
    throw "Binary not found: $BinaryPath"
}
if (-not (Test-Path -LiteralPath $PrivateKeyPath)) {
    throw "Private key file not found: $PrivateKeyPath"
}

$privateKeyXml = Get-Content -LiteralPath $PrivateKeyPath -Raw
$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
try {
    $rsa.FromXmlString($privateKeyXml)
    if ($rsa.PublicOnly) {
        throw "The key at $PrivateKeyPath is public-only - it cannot sign. Use the private key file produced by the key-generation step in docs/self-update-signing.md."
    }

    $fileBytes = [System.IO.File]::ReadAllBytes($BinaryPath)
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $signatureBytes = $rsa.SignData($fileBytes, $sha256)
    }
    finally {
        $sha256.Dispose()
    }
    $signatureBase64 = [Convert]::ToBase64String($signatureBytes)

    $sigPath = $BinaryPath + '.sig'
    [System.IO.File]::WriteAllText($sigPath, $signatureBase64, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "Signed: $sigPath"
}
finally {
    $rsa.Dispose()
}
