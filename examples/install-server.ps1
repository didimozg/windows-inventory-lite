$ErrorActionPreference = 'Stop'
$token = Read-Host 'Server ingestion token'
$admin = Get-Credential -UserName 'inventory-admin' -Message 'Dashboard administrator'

.\src\Install-Server.ps1 `
    -ListenPrefix 'http://+:8080/' `
    -DataPath 'C:\ProgramData\WindowsInventoryLite\server-data' `
    -WebUsername $admin.UserName `
    -WebPassword $admin.GetNetworkCredential().Password `
    -Token $token `
    -OpenFirewall
