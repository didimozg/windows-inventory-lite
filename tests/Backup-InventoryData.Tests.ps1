$ErrorActionPreference = 'Stop'
Describe 'Offline inventory backup and restore' {
    BeforeAll {
        $script:BackupScript = Join-Path $PSScriptRoot '..\src\Backup-InventoryData.ps1'
        . $script:BackupScript -BackupPath 'unused'
    }

    It 'backs up and restores identical data/configuration into new destinations' {
        $data = Join-Path $TestDrive 'source-data'
        $config = Join-Path $TestDrive 'source-config.json'
        $backup = Join-Path $TestDrive 'backup'
        $restored = Join-Path $TestDrive 'restored-data'
        $restoredConfig = Join-Path $TestDrive 'restored-config.json'
        New-Item -Path $data -ItemType Directory | Out-Null
        [IO.File]::WriteAllText((Join-Path $data 'PC.json'), '{"computerName":"PC","clientVersion":"fixture"}')
        $registerDirectory = Join-Path $data '_register'
        New-Item -Path $registerDirectory -ItemType Directory | Out-Null
        $register = @{schemaVersion=1;revision=7;assets=@(@{id='asset-fixture';inventoryNumber='INV-1'});workplaces=@(@{id='workplace-fixture';name='Room 205'});assignments=@(@{id='assignment-fixture';assetId='asset-fixture';workplaceId='workplace-fixture';startedAtUtc='2026-12-15T10:00:00Z';endedAtUtc='2026-12-15T12:00:00Z'});audit=@()}
        $register | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $registerDirectory 'equipment.json') -Encoding UTF8
        [IO.File]::WriteAllText($config, '{"Token":"fixture-not-a-real-token"}')
        & $script:BackupScript -BackupPath $backup -DataPath $data -ConfigPath $config -ServerStopped
        $manifest = Test-InventoryBackup -Root $backup
        @($manifest.files).Count | Should -Be 3
        & $script:BackupScript -BackupPath $backup -DataPath $restored -ConfigPath $restoredConfig -Restore -ServerStopped
        [IO.File]::ReadAllText($restoredConfig) | Should -Be ([IO.File]::ReadAllText($config))
        (Get-FileHash (Join-Path $restored 'PC.json')).Hash | Should -Be (Get-FileHash (Join-Path $data 'PC.json')).Hash
        (Get-FileHash (Join-Path $restored '_register\equipment.json')).Hash | Should -Be (Get-FileHash (Join-Path $data '_register\equipment.json')).Hash
        $restoredRegister = Get-Content -LiteralPath (Join-Path $restored '_register\equipment.json') -Raw | ConvertFrom-Json
        $restoredRegister.revision | Should -Be 7
        $restoredRegister.assignments[0].assetId | Should -Be 'asset-fixture'
        $restoredRegister.assignments[0].endedAtUtc | Should -Be '2026-12-15T12:00:00Z'
        { & $script:BackupScript -BackupPath $backup -DataPath $restored -ConfigPath $restoredConfig -Restore -ServerStopped } | Should -Throw '*never overwritten*'
        Add-Content -LiteralPath (Join-Path $backup 'data\PC.json') -Value 'tampered'
        { Test-InventoryBackup -Root $backup } | Should -Throw '*integrity*'
    }

    It 'rejects traversal paths and requires an explicit offline acknowledgement' {
        foreach ($unsafe in @('../secret', '/absolute', 'data/../../secret', 'C:/secret', 'data\secret')) {
            { Get-BackupRelativeTarget -Root $TestDrive -RelativePath $unsafe } | Should -Throw
        }
        { & $script:BackupScript -BackupPath (Join-Path $TestDrive 'unused') } | Should -Throw '*ServerStopped*'
    }

    It 'supports a non-writing backup preview' {
        $data = Join-Path $TestDrive 'preview-data'
        New-Item -Path $data -ItemType Directory | Out-Null
        $config = Join-Path $TestDrive 'preview-config.json'
        '{}' | Set-Content $config
        $backup = Join-Path $TestDrive 'preview-backup'
        & $script:BackupScript -BackupPath $backup -DataPath $data -ConfigPath $config -ServerStopped -WhatIf
        Test-Path -LiteralPath $backup | Should -BeFalse
    }
}
