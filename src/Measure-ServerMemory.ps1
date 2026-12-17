#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(0, 2147483647)][int]$ProcessId = 0,
    [ValidateRange(1, 3600)][int]$IntervalSeconds = 60,
    [ValidateRange(1, 1000000)][int]$Samples = 20160,
    [string]$OutputDirectory = (Join-Path $env:TEMP 'WindowsInventoryLite-memory'),
    [ValidateRange(1024, 104857600)][long]$MaximumFileBytes = 10485760,
    [ValidateRange(1, 20)][int]$MaximumFiles = 5
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-InventoryMemorySample {
    param([int]$TargetProcessId)
    $process = Get-Process -Id $TargetProcessId -ErrorAction Stop
    try {
        $process.Refresh()
        $sample = [ordered]@{
            TimestampUtc = [DateTime]::UtcNow.ToString('o')
            ProcessId = $process.Id
            ProcessName = $process.ProcessName
            ProcessStartedUtc = $process.StartTime.ToUniversalTime().ToString('o')
            PrivateBytes = $process.PrivateMemorySize64
            WorkingSetBytes = $process.WorkingSet64
            Handles = $process.HandleCount
            Threads = $process.Threads.Count
            ManagedHeapBytes = $null
            Gen2Collections = $null
            ManagedCounterStatus = 'unavailable'
        }
        try {
            $counter = Get-CimInstance -ClassName Win32_PerfFormattedData_NETFramework_NETCLRMemory -Filter "ProcessID = $TargetProcessId" -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First 1
            if ($null -ne $counter) {
                $sample.ManagedHeapBytes = $counter.NumberBytesinallHeaps
                $sample.Gen2Collections = $counter.NumberGen2Collections
                $sample.ManagedCounterStatus = 'ok'
            }
        }
        catch { $sample.ManagedCounterStatus = 'unavailable' }
        return [pscustomobject]$sample
    }
    finally { $process.Dispose() }
}

function Write-InventoryMemorySample {
    param([string]$Path, [object]$Sample, [long]$LimitBytes)
    $lines = @($Sample | ConvertTo-Csv -NoTypeInformation)
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $exists = Test-Path -LiteralPath $Path
    $text = if ($exists) { $lines[1] + "`r`n" } else { ($lines -join "`r`n") + "`r`n" }
    $length = if ($exists) { (Get-Item -LiteralPath $Path).Length } else { 0 }
    if ($length + $utf8.GetByteCount($text) -gt $LimitBytes) { return $false }
    [IO.File]::AppendAllText($Path, $text, $utf8)
    return $true
}

if ($MyInvocation.InvocationName -ne '.') {
    if ($ProcessId -eq 0) {
        $servers = @(Get-Process -Name WindowsInventoryLiteServer -ErrorAction SilentlyContinue)
        if ($servers.Count -ne 1) { throw 'Specify -ProcessId when exactly one WindowsInventoryLiteServer process is not running.' }
        $ProcessId = $servers[0].Id
        foreach ($serverProcess in $servers) { $serverProcess.Dispose() }
    }
    $directory = [IO.Path]::GetFullPath($OutputDirectory)
    New-Item -Path $directory -ItemType Directory -Force | Out-Null
    $sessionId = [Guid]::NewGuid().ToString('N')
    $slot = 0
    $started = (Get-InventoryMemorySample -TargetProcessId $ProcessId).ProcessStartedUtc
    Write-Output "Memory samples: $directory (session $sessionId)"
    for ($index = 0; $index -lt $Samples; $index++) {
        $sample = Get-InventoryMemorySample -TargetProcessId $ProcessId
        if ($sample.ProcessStartedUtc -ne $started) { throw 'The process identity changed; start a new measurement session.' }
        $path = Join-Path $directory ("memory-$sessionId-$slot.csv")
        if (-not (Write-InventoryMemorySample -Path $path -Sample $sample -LimitBytes $MaximumFileBytes)) {
            $slot = ($slot + 1) % $MaximumFiles
            $path = Join-Path $directory ("memory-$sessionId-$slot.csv")
            # Only this invocation's generated ring files can be truncated.
            [IO.File]::WriteAllText($path, '', (New-Object Text.UTF8Encoding($false)))
            if (-not (Write-InventoryMemorySample -Path $path -Sample $sample -LimitBytes $MaximumFileBytes)) {
                throw 'MaximumFileBytes is too small for a sample.'
            }
        }
        if ($index + 1 -lt $Samples) { Start-Sleep -Seconds $IntervalSeconds }
    }
}
