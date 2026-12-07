$ErrorActionPreference = 'Stop'

Describe 'Windows Inventory Lite Install-Client client-data layout' {
    BeforeAll {
        $script:ProjectRoot = Split-Path -Parent $PSScriptRoot
        $script:ScriptPath = Join-Path -Path $script:ProjectRoot -ChildPath 'src\Install-Client.ps1'
        . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory'
    }

    It 'rejects a shell-unsafe InstallPath' {
        { . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory' -InstallPath 'C:\wil&calc.exe' } | Should -Throw '*InstallPath*'
    }

    It 'rejects an InstallPath containing a percent sign (cmd.exe /c expands %VAR%)' {
        { . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory' -InstallPath 'C:\wil%WINDIR%' } | Should -Throw '*InstallPath*'
    }

    It 'rejects a shell-unsafe EnrollmentToken' {
        { . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory' -EnrollmentToken 'abc&calc.exe' } | Should -Throw '*EnrollmentToken*'
    }

    It 'accepts a safe InstallPath' {
        { . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory' -InstallPath 'C:\ProgramData\WindowsInventoryLite\client-data' } | Should -Not -Throw
    }

    It 'Get-ClientServiceCommand embeds --output and --debug-log-path' {
        $command = Get-ClientServiceCommand -ServicePath 'C:\ProgramData\WindowsInventoryLite\client-data\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -SharePath '' -OutputDirectory 'C:\ProgramData\WindowsInventoryLite\client-data' -DebugLogPath 'C:\ProgramData\WindowsInventoryLite\client-data\_logs\debug-client.log'
        $command | Should -Match '--output "C:\\ProgramData\\WindowsInventoryLite\\client-data"'
        $command | Should -Match '--debug-log-path "C:\\ProgramData\\WindowsInventoryLite\\client-data\\_logs\\debug-client\.log"'
    }

    It 'Get-ClientServiceCommand emits --software-check-interval-hours alongside --interval-hours' {
        $command = Get-ClientServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -SoftwareHours 12 -SharePath '' -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log'
        $command | Should -Match '--interval-hours 6'
        $command | Should -Match '--software-check-interval-hours 12'
    }

    It 'Get-ClientServiceCommand defaults --software-check-interval-hours to 6 when not supplied' {
        $command = Get-ClientServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -SharePath '' -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log'
        $command | Should -Match '--software-check-interval-hours 6'
    }

    It 'Get-ClientServiceCommand still includes --share when provided' {
        $command = Get-ClientServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -SharePath '\\server\drop' -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log'
        $command | Should -Match '--share "\\\\server\\drop"'
    }

    It 'Get-ClientServiceCommand never embeds the ingestion token on the command line' {
        $command = Get-ClientServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -SharePath '' -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log'
        $command | Should -Not -Match '--token'
    }

    It 'Get-ClientServiceCommand appends --require-https-self-update and --require-signed-self-update when both switches are set' {
        $command = Get-ClientServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -SharePath '' -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log' -RequireHttpsSelfUpdate -RequireSignedSelfUpdate
        $command | Should -Match '--require-https-self-update'
        $command | Should -Match '--require-signed-self-update'
    }

    It 'Get-ClientServiceCommand omits both flags when neither switch is set' {
        $command = Get-ClientServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -SharePath '' -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log'
        $command | Should -Not -Match '--require-https-self-update'
        $command | Should -Not -Match '--require-signed-self-update'
    }

    It 'Get-ClientServiceCommand appends --allow-http-self-update-fallback when the switch is set' {
        $command = Get-ClientServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -SharePath '' -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log' -AllowHttpSelfUpdateFallback
        $command | Should -Match '--allow-http-self-update-fallback'
    }

    It 'Get-ClientServiceCommand omits --allow-http-self-update-fallback when the switch is not set' {
        $command = Get-ClientServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -SharePath '' -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log'
        $command | Should -Not -Match '--allow-http-self-update-fallback'
    }

    It 'Set-ServiceEnvironmentToken writes WIL_INGESTION_TOKEN to the Environment value' {
        # TestRegistry: is a Pester-managed scratch registry key, torn down
        # automatically after this test - real HKLM\SYSTEM is never touched.
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeService1'
        New-Item -Path (Join-Path -Path $registryRoot -ChildPath $serviceName) -Force | Out-Null
        Set-ServiceEnvironmentToken -ServiceName $serviceName -SharedToken 'abc123' -ServiceRegistryRoot $registryRoot
        $environment = (Get-ItemProperty -LiteralPath (Join-Path -Path $registryRoot -ChildPath $serviceName) -Name 'Environment').Environment
        $environment | Should -Contain 'WIL_INGESTION_TOKEN=abc123'
    }

    It 'Set-ServiceEnvironmentToken removes the Environment value when the token is empty' {
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeService2'
        New-Item -Path (Join-Path -Path $registryRoot -ChildPath $serviceName) -Force | Out-Null
        Set-ServiceEnvironmentToken -ServiceName $serviceName -SharedToken 'abc123' -ServiceRegistryRoot $registryRoot
        Set-ServiceEnvironmentToken -ServiceName $serviceName -SharedToken '' -ServiceRegistryRoot $registryRoot
        # Not using Get-ItemProperty's -Name filter: asking it for a value
        # that no longer exists throws under this project's Set-StrictMode
        # -Version 2.0 + $ErrorActionPreference = 'Stop', ignoring
        # -ErrorAction SilentlyContinue (confirmed live) - see
        # Get-ServiceEnvironmentToken's comment in Deploy-ClientGpo.ps1.
        $item = Get-ItemProperty -LiteralPath (Join-Path -Path $registryRoot -ChildPath $serviceName) -ErrorAction SilentlyContinue
        $environment = $null
        if ($item -and $item.PSObject.Properties['Environment']) {
            $environment = $item.Environment
        }
        $environment | Should -BeNullOrEmpty
    }

    It 'Set-ServiceEnvironmentToken writes WIL_ENROLLMENT_TOKEN alongside WIL_INGESTION_TOKEN as separate Environment lines' {
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeServiceBothTokens'
        New-Item -Path (Join-Path -Path $registryRoot -ChildPath $serviceName) -Force | Out-Null
        Set-ServiceEnvironmentToken -ServiceName $serviceName -SharedToken 'abc123' -EnrollmentToken 'enroll-xyz' -ServiceRegistryRoot $registryRoot
        $environment = (Get-ItemProperty -LiteralPath (Join-Path -Path $registryRoot -ChildPath $serviceName) -Name 'Environment').Environment
        $environment | Should -Contain 'WIL_INGESTION_TOKEN=abc123'
        $environment | Should -Contain 'WIL_ENROLLMENT_TOKEN=enroll-xyz'
    }

    It 'Set-ServiceEnvironmentToken writes only WIL_ENROLLMENT_TOKEN when no shared token is supplied' {
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeServiceEnrollmentOnly'
        New-Item -Path (Join-Path -Path $registryRoot -ChildPath $serviceName) -Force | Out-Null
        Set-ServiceEnvironmentToken -ServiceName $serviceName -SharedToken '' -EnrollmentToken 'enroll-only' -ServiceRegistryRoot $registryRoot
        $environment = (Get-ItemProperty -LiteralPath (Join-Path -Path $registryRoot -ChildPath $serviceName) -Name 'Environment').Environment
        $environment | Should -Contain 'WIL_ENROLLMENT_TOKEN=enroll-only'
        # Not `-Not -Contain 'WIL_INGESTION_TOKEN='` - that compares against
        # the bare prefix with nothing after it, which a real
        # "WIL_INGESTION_TOKEN=<value>" line (always non-empty when written
        # at all) could never exactly equal either way, making the check
        # vacuously true regardless of whether the line was actually
        # omitted. Match the prefix with a wildcard instead.
        ($environment | Where-Object { $_ -like 'WIL_INGESTION_TOKEN=*' }) | Should -BeNullOrEmpty
    }

    It 'Set-RestrictedServiceRegistryKeyAcl removes BUILTIN\Users and grants only Administrators+SYSTEM' {
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeServiceAcl1'
        $servicePath = Join-Path -Path $registryRoot -ChildPath $serviceName
        New-Item -Path $servicePath -Force | Out-Null

        # TestRegistry: keys inherit a permissive ACL from their real parent
        # (HKCU\Software\Pester\...) that includes BUILTIN\Users - the same
        # shape the real HKLM\SYSTEM\CurrentControlSet\Services subkey has,
        # which is exactly the gap this function closes. If this ever stops
        # being true (a Pester internals change), this test would silently
        # pass for the wrong reason - the assertions below check the
        # POST-condition regardless, so that risk is contained.
        # Keep a WRITE_DAC handle open so this test can restore its scratch key
        # after verifying that a non-elevated identity loses read access.
        $nativePath = (Get-Item -Path $servicePath).Name.Substring('HKEY_CURRENT_USER\'.Length)
        $rights = [Security.AccessControl.RegistryRights]::ChangePermissions -bor [Security.AccessControl.RegistryRights]::ReadPermissions
        $cleanupKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($nativePath, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
        $originalAcl = $cleanupKey.GetAccessControl()
        try {
            Set-RestrictedServiceRegistryKeyAcl -ServiceName $serviceName -ServiceRegistryRoot $registryRoot

            # Registry KEY_READ-class access (unlike NTFS Get-Acl, which only
            # needs READ_CONTROL - implicitly granted to an object's owner) has
            # no owner-implicit bypass. So once the ACL above is locked to
            # Administrators+SYSTEM only, an Administrator can still read it
            # back, but a non-admin test identity - including this key's own
            # creator - can no longer even open it for read. Branch on the
            # current identity so the assertion is meaningful in both kinds of
            # environment instead of being permanently red on a non-admin box.
            $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            if ($isAdmin) {
                $acl = Get-Acl -Path $servicePath
                $identities = $acl.Access | ForEach-Object { $_.IdentityReference.Value }
                $identities | Should -Not -Contain 'BUILTIN\Users'
                $identities | Should -Not -Contain 'Everyone'
                $identities | Should -Not -Contain 'NT AUTHORITY\Authenticated Users'

                $adminSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
                $systemSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
                $adminAccount = $adminSid.Translate([System.Security.Principal.NTAccount]).Value
                $systemAccount = $systemSid.Translate([System.Security.Principal.NTAccount]).Value
                $identities | Should -Contain $adminAccount
                $identities | Should -Contain $systemAccount
            }
            else {
                # Confirmed empirically: Get-Acl on an access-denied registry
                # path does not throw (even with -ErrorAction Stop) - it
                # silently returns $null. The same call would have returned a
                # real ACL before the fix, via the inherited BUILTIN\Users
                # grant it just removed - the null result itself is proof the
                # restriction works.
                $deniedAcl = Get-Acl -Path $servicePath -ErrorAction SilentlyContinue
                $deniedAcl | Should -BeNullOrEmpty
            }
        }
        finally {
            try {
                # Mark the access section as modified; an untouched ACL object
                # makes RegistryKey.SetAccessControl skip the DACL update.
                $originalAcl.SetSecurityDescriptorSddlForm($originalAcl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access), [Security.AccessControl.AccessControlSections]::Access)
                $cleanupKey.SetAccessControl($originalAcl)
            }
            finally { $cleanupKey.Close() }
        }
    }

    It 'Remove-LegacyClientFiles deletes the old bare-root exe and client-version.txt when the new path differs' {
        $legacyRoot = Join-Path -Path $TestDrive -ChildPath 'legacy'
        New-Item -Path $legacyRoot -ItemType Directory -Force | Out-Null
        $legacyExe = Join-Path -Path $legacyRoot -ChildPath 'WindowsInventoryLiteClient.exe'
        $legacyVersion = Join-Path -Path $legacyRoot -ChildPath 'client-version.txt'
        Set-Content -LiteralPath $legacyExe -Value 'stub'
        Set-Content -LiteralPath $legacyVersion -Value '0.21.3'

        Remove-LegacyClientFiles -LegacyRoot $legacyRoot -NewServicePath (Join-Path -Path $TestDrive -ChildPath 'client-data\WindowsInventoryLiteClient.exe')

        Test-Path -LiteralPath $legacyExe | Should -Be $false
        Test-Path -LiteralPath $legacyVersion | Should -Be $false
    }

    It 'Remove-LegacyClientFiles is a no-op when the new service path IS the legacy path' {
        $legacyRoot = Join-Path -Path $TestDrive -ChildPath 'legacy2'
        New-Item -Path $legacyRoot -ItemType Directory -Force | Out-Null
        $legacyExe = Join-Path -Path $legacyRoot -ChildPath 'WindowsInventoryLiteClient.exe'
        Set-Content -LiteralPath $legacyExe -Value 'stub'

        Remove-LegacyClientFiles -LegacyRoot $legacyRoot -NewServicePath $legacyExe

        Test-Path -LiteralPath $legacyExe | Should -Be $true
    }
}
