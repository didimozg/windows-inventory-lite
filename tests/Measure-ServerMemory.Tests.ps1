$ErrorActionPreference = 'Stop'
Describe 'Bounded server memory diagnostics' {
    BeforeAll { . (Join-Path $PSScriptRoot '..\src\Measure-ServerMemory.ps1') }

    It 'records process identity and marks missing CLR counters explicitly' {
        Mock Get-CimInstance { throw 'Counters unavailable' }
        $sample = Get-InventoryMemorySample -TargetProcessId $PID
        $sample.ProcessId | Should -Be $PID
        $sample.PrivateBytes | Should -BeGreaterThan 0
        $sample.Threads | Should -BeGreaterThan 0
        $sample.ManagedCounterStatus | Should -Be 'unavailable'
        $sample.ManagedHeapBytes | Should -BeNullOrEmpty
    }

    It 'appends rows without duplicating headers and refuses to exceed the byte limit' {
        $path = Join-Path $TestDrive 'samples.csv'
        $sample = [pscustomobject]@{ TimestampUtc = '2026-12-15'; PrivateBytes = 123; Note = 'fixture' }
        Write-InventoryMemorySample -Path $path -Sample $sample -LimitBytes 1024 | Should -BeTrue
        Write-InventoryMemorySample -Path $path -Sample $sample -LimitBytes 1024 | Should -BeTrue
        @(Import-Csv $path).Count | Should -Be 2
        $original = [IO.File]::ReadAllText($path)
        Write-InventoryMemorySample -Path $path -Sample $sample -LimitBytes 1 | Should -BeFalse
        [IO.File]::ReadAllText($path) | Should -Be $original
    }
}
