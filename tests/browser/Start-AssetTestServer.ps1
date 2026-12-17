#requires -Version 5.1
param(
    [Parameter(Mandatory = $true)][string]$FixtureRoot,
    [Parameter(Mandatory = $true)][int]$Port
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$assembly = [Reflection.Assembly]::LoadFile((Join-Path $repo 'build\WindowsInventoryLiteServer.exe'))
$optionsType = $assembly.GetType('WindowsInventoryLite.ServerOptions')
$arguments = [string[]]@('--bind', '127.0.0.1', '--port', [string]$Port, '--data', (Join-Path $FixtureRoot 'data'), '--config', (Join-Path $FixtureRoot 'config.json'), '--content', (Join-Path $repo 'server\dashboard'))
$options = $optionsType.GetMethod('Parse').Invoke($null, (,$arguments))
$serverType = $assembly.GetType('WindowsInventoryLite.InventoryServer')
$server = [Activator]::CreateInstance($serverType, [Reflection.BindingFlags]'Instance,Public,NonPublic', $null, @($options), $null)
$serverType.GetMethod('Start').Invoke($server, @())
try {
    [IO.File]::WriteAllText((Join-Path $FixtureRoot 'ready'), 'ready')
    $deadline = [DateTime]::UtcNow.AddMinutes(3)
    while (-not (Test-Path -LiteralPath (Join-Path $FixtureRoot 'stop')) -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
}
finally { $serverType.GetMethod('Stop').Invoke($server, @()) }
