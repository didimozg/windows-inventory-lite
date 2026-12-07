$ErrorActionPreference = 'Stop'
$token = Read-Host 'Server ingestion token'

.\src\Build-Client.ps1 -OutputPath '.\build\WindowsInventoryLiteClient.exe'
.\build\WindowsInventoryLiteClient.exe --once --token $token --output '.\output' --server-url 'http://inventory.example.local:8080/api/v1/inventory'
