$ErrorActionPreference = 'Stop'

Describe 'Windows inventory branch scope' {
    BeforeAll {
        $script:ProjectRoot = Split-Path -Parent $PSScriptRoot
    }

    It 'excludes retired client and deployment components' {
        foreach ($relative in @('linux-client', 'deploy/linux-client', 'src/Build-LinuxClient.ps1', 'src/Install-ClientDebianSSH.ps1', 'src/Uninstall-ClientDebianSSH.ps1', 'src/WilLinuxSshCommon.ps1', 'src/client/WsusScanner.cs')) {
            Test-Path -LiteralPath (Join-Path $script:ProjectRoot $relative) | Should -BeFalse
        }
    }

    It 'builds an inventory-only service command with its reporting and update policy flags intact' {
        $path = Join-Path $script:ProjectRoot 'src/Install-Client.ps1'
        $tokens = $null
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        foreach ($name in @('ConvertTo-ServiceArgValue', 'Get-ClientServiceCommand')) {
            $definition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
            . ([scriptblock]::Create($definition.Extent.Text))
        }
        $command = Get-ClientServiceCommand -ServicePath 'C:\Inventory\client.exe' -Url 'https://inventory.example.local/api/v1/inventory' -Hours 8 -OutputDirectory 'C:\Inventory\data' -DebugLogPath 'C:\Inventory\debug.log' -RequireHttpsSelfUpdate -RequireSignedSelfUpdate
        $command | Should -Match '--interval-hours 8'
        $command | Should -Match '--debug-log-path'
        $command | Should -Match '--require-https-self-update'
        $command | Should -Match '--require-signed-self-update'
        $command | Should -Not -Match 'software-check|windows-update-check|third-party-software-check'
    }
}
