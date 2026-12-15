$ErrorActionPreference = 'Stop'

Describe 'Windows Inventory Lite project' {
    BeforeAll {
        $script:ProjectRoot = Split-Path -Parent $PSScriptRoot
    }





    It 'parses every retained PowerShell script' {
        $paths = @(Get-ChildItem -LiteralPath $script:ProjectRoot -Filter '*.ps1' -Recurse -File | Where-Object { $_.FullName -notmatch '[\\/](build|\.git)[\\/]' })
        $paths.Count | Should -BeGreaterThan 10
        foreach ($file in $paths) {
            $tokens = $null
            $errors = $null
            [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors) | Out-Null
            @($errors).Count | Should -Be 0 -Because $file.FullName
        }
    }
    It 'does not require PowerShell 7 syntax' {
        Get-ChildItem -LiteralPath (Join-Path -Path $script:ProjectRoot -ChildPath 'src') -Filter '*.ps1' -Recurse | ForEach-Object {
            $text = Get-Content -LiteralPath $_.FullName -Raw
            $text | Should -Not -Match 'ForEach-Object\s+-Parallel'
        }
    }
}
