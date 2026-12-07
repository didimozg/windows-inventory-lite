$ErrorActionPreference = 'Stop'
$token = Read-Host 'Server ingestion token'

.\src\Install-Client.ps1 `
    -ServerUrl 'http://inventory.example.local:8080/api/v1/inventory' `
    -Token $token `
    -IntervalHours 6
