$ErrorActionPreference = 'Stop'

Describe 'Windows Inventory Lite Deploy-ClientGpo client-data layout' {
    BeforeAll {
        $script:ProjectRoot = Split-Path -Parent $PSScriptRoot
        $script:ScriptPath = Join-Path -Path $script:ProjectRoot -ChildPath 'deploy\client\Deploy-ClientGpo.ps1'
        . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory'
    }

    It 'restarts a running service after token changes and waits before starting' {
        $script:ServiceTransitions = New-Object 'System.Collections.Generic.List[string]'
        $fakeService = [pscustomobject]@{ Status = 'Running' }
        $fakeService | Add-Member ScriptMethod WaitForStatus {
            param($status, $timeout)
            $script:ServiceTransitions.Add('wait-' + $status)
            $this.Status = [string]$status
        }
        Mock Get-Service { $fakeService }
        Mock Write-DeployLog {}
        Mock Invoke-ServiceControl { $script:ServiceTransitions.Add($Arguments[0]) }
        Start-ExistingClientService -ServiceName 'FakeClient' -TokensChanged $true
        ($script:ServiceTransitions -join ',') | Should -Be 'stop,wait-Stopped,start,wait-Running'
    }

    It 'does not restart an unchanged running service' {
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Invoke-ServiceControl {}
        Start-ExistingClientService -ServiceName 'FakeClient' -TokensChanged $false
        Should -Invoke Invoke-ServiceControl -Times 0 -Exactly
    }

    It 'does not start the service if stopping after token rotation fails' {
        $fakeService = [pscustomobject]@{ Status = 'Running' }
        $fakeService | Add-Member ScriptMethod WaitForStatus { param($status, $timeout) throw 'Stop timed out' }
        Mock Get-Service { $fakeService }
        Mock Invoke-ServiceControl {}
        { Start-ExistingClientService -ServiceName 'FakeClient' -TokensChanged $true } | Should -Throw '*Stop timed out*'
        Should -Invoke Invoke-ServiceControl -Times 0 -Exactly -ParameterFilter { $Arguments[0] -eq 'start' }
    }

    It 'starts a stopped service without stopping it again' {
        $fakeService = [pscustomobject]@{ Status = 'Stopped' }
        $fakeService | Add-Member ScriptMethod WaitForStatus { param($status, $timeout) $this.Status = [string]$status }
        Mock Get-Service { $fakeService }
        Mock Write-DeployLog {}
        Mock Invoke-ServiceControl {}
        Start-ExistingClientService -ServiceName 'FakeClient' -TokensChanged $true
        $fakeService.Status | Should -Be 'Running'
        Should -Invoke Invoke-ServiceControl -Times 1 -Exactly -ParameterFilter { $Arguments[0] -eq 'start' }
        Should -Invoke Invoke-ServiceControl -Times 0 -Exactly -ParameterFilter { $Arguments[0] -eq 'stop' }
    }

    It 'rejects a shell-unsafe InstallPath' {
        { . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory' -InstallPath 'C:\wil&calc.exe' } | Should -Throw '*InstallPath*'
    }

    It 'accepts a safe InstallPath' {
        { . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory' -InstallPath 'C:\ProgramData\WindowsInventoryLite\client-data' } | Should -Not -Throw
    }

    # Install-ClientWinRM.ps1's RemoteDeployScriptBlock sets this on the
    # remote powershell.exe process it spawns instead of passing -Token
    # directly (see that script's own fix/test) - this is the receiving
    # side of that fix.
    It 'falls back to WIL_INGESTION_TOKEN when -Token is not supplied' {
        $originalToken = $env:WIL_INGESTION_TOKEN
        try {
            $env:WIL_INGESTION_TOKEN = 'token-from-environment'
            . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory'
            $Token | Should -Be 'token-from-environment'
        }
        finally {
            if ($null -eq $originalToken) {
                Remove-Item Env:\WIL_INGESTION_TOKEN -ErrorAction SilentlyContinue
            }
            else {
                $env:WIL_INGESTION_TOKEN = $originalToken
            }
            . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory'
        }
    }

    It 'falls back to WIL_ENROLLMENT_TOKEN when -EnrollmentToken is not supplied' {
        $originalToken = $env:WIL_ENROLLMENT_TOKEN
        try {
            $env:WIL_ENROLLMENT_TOKEN = 'enrollment-token-from-environment'
            . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory'
            $EnrollmentToken | Should -Be 'enrollment-token-from-environment'
        }
        finally {
            if ($null -eq $originalToken) {
                Remove-Item Env:\WIL_ENROLLMENT_TOKEN -ErrorAction SilentlyContinue
            }
            else {
                $env:WIL_ENROLLMENT_TOKEN = $originalToken
            }
            . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory'
        }
    }

    It 'prefers an explicit -EnrollmentToken over WIL_ENROLLMENT_TOKEN' {
        $originalToken = $env:WIL_ENROLLMENT_TOKEN
        try {
            $env:WIL_ENROLLMENT_TOKEN = 'enrollment-token-from-environment'
            . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory' -EnrollmentToken 'explicit-enrollment-token'
            $EnrollmentToken | Should -Be 'explicit-enrollment-token'
        }
        finally {
            if ($null -eq $originalToken) {
                Remove-Item Env:\WIL_ENROLLMENT_TOKEN -ErrorAction SilentlyContinue
            }
            else {
                $env:WIL_ENROLLMENT_TOKEN = $originalToken
            }
            . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory'
        }
    }

    It 'Get-ServiceEnvironmentToken returns an empty string for WIL_ENROLLMENT_TOKEN when no Environment value is set' {
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeServiceNoEnrollmentToken'
        New-Item -Path (Join-Path -Path $registryRoot -ChildPath $serviceName) -Force | Out-Null
        Get-ServiceEnvironmentToken -ServiceName $serviceName -VariableName 'WIL_ENROLLMENT_TOKEN' -ServiceRegistryRoot $registryRoot | Should -Be ''
    }

    It 'Set-ServiceEnvironmentToken writes both the ingestion and enrollment tokens as separate Environment lines, independently readable' {
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeServiceBothTokens'
        New-Item -Path (Join-Path -Path $registryRoot -ChildPath $serviceName) -Force | Out-Null
        Set-ServiceEnvironmentToken -ServiceName $serviceName -SharedToken 'shared-abc' -EnrollmentToken 'enroll-xyz' -ServiceRegistryRoot $registryRoot
        Get-ServiceEnvironmentToken -ServiceName $serviceName -VariableName 'WIL_INGESTION_TOKEN' -ServiceRegistryRoot $registryRoot | Should -Be 'shared-abc'
        Get-ServiceEnvironmentToken -ServiceName $serviceName -VariableName 'WIL_ENROLLMENT_TOKEN' -ServiceRegistryRoot $registryRoot | Should -Be 'enroll-xyz'
    }

    # Regression coverage for a real bug found during review: the full
    # reinstall path (any version mismatch - every package upgrade, or a
    # self-updated client) deletes and recreates the whole service key via
    # sc.exe, wiping its Environment value - including a client's own
    # self-learned per-machine ingestion token, which this script's own
    # -Token parameter never knows about in the EnrollmentToken-only flow.
    # Resolve-TokenForRedeploy is the pure decision both the "already
    # current" branch and the full-reinstall branch now share.
    It 'Resolve-TokenForRedeploy prefers an explicit token over the currently stored one' {
        Resolve-TokenForRedeploy -ExplicitToken 'explicit-token' -CurrentlyStoredToken 'learned-token' | Should -Be 'explicit-token'
    }

    It 'Resolve-TokenForRedeploy preserves the currently stored token when no explicit token is supplied' {
        Resolve-TokenForRedeploy -ExplicitToken '' -CurrentlyStoredToken 'learned-token' | Should -Be 'learned-token'
    }

    It 'Resolve-TokenForRedeploy returns empty when neither an explicit nor a stored token exists' {
        Resolve-TokenForRedeploy -ExplicitToken '' -CurrentlyStoredToken '' | Should -Be ''
    }

    It 'prefers an explicit -Token over WIL_INGESTION_TOKEN' {
        $originalToken = $env:WIL_INGESTION_TOKEN
        try {
            $env:WIL_INGESTION_TOKEN = 'token-from-environment'
            . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory' -Token 'explicit-token'
            $Token | Should -Be 'explicit-token'
        }
        finally {
            if ($null -eq $originalToken) {
                Remove-Item Env:\WIL_INGESTION_TOKEN -ErrorAction SilentlyContinue
            }
            else {
                $env:WIL_INGESTION_TOKEN = $originalToken
            }
            . $script:ScriptPath -ServerUrl 'https://example.local/api/v1/inventory'
        }
    }

    It 'Get-DesiredServiceCommand embeds --output and --debug-log-path' {
        $command = Get-DesiredServiceCommand -ServicePath 'C:\ProgramData\WindowsInventoryLite\client-data\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -OutputDirectory 'C:\ProgramData\WindowsInventoryLite\client-data' -DebugLogPath 'C:\ProgramData\WindowsInventoryLite\client-data\_logs\debug-client.log'
        $command | Should -Match '--output "C:\\ProgramData\\WindowsInventoryLite\\client-data"'
        $command | Should -Match '--debug-log-path "C:\\ProgramData\\WindowsInventoryLite\\client-data\\_logs\\debug-client\.log"'
    }



    It 'Get-DesiredServiceCommand uses the reporting interval without retired job arguments' {
        $command = Get-DesiredServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log'
        $command | Should -Match '--interval-hours 6'
        $command | Should -Not -Match '--software-check-interval-hours'
    }

    It 'Get-DesiredServiceCommand never embeds the ingestion token on the command line' {
        $command = Get-DesiredServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log'
        $command | Should -Not -Match '--token'
    }

    It 'Get-DesiredServiceCommand appends --allow-http-self-update-fallback when the switch is set' {
        $command = Get-DesiredServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log' -AllowHttpSelfUpdateFallback
        $command | Should -Match '--allow-http-self-update-fallback'
    }

    It 'Get-DesiredServiceCommand omits --allow-http-self-update-fallback when the switch is not set' {
        $command = Get-DesiredServiceCommand -ServicePath 'C:\x\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -OutputDirectory 'C:\x' -DebugLogPath 'C:\x\_logs\debug-client.log'
        $command | Should -Not -Match '--allow-http-self-update-fallback'
    }

    It 'Get-DesiredServiceCommand differs between the legacy bare-root path and the new client-data path, so an already-installed client is detected as needing reinstall' {
        $legacyCommand = Get-DesiredServiceCommand -ServicePath 'C:\ProgramData\WindowsInventoryLite\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -OutputDirectory 'C:\ProgramData\WindowsInventoryLite' -DebugLogPath 'C:\ProgramData\WindowsInventoryLite\_logs\debug-client.log'
        $newCommand = Get-DesiredServiceCommand -ServicePath 'C:\ProgramData\WindowsInventoryLite\client-data\WindowsInventoryLiteClient.exe' -Url 'https://example.local/api/v1/inventory' -Hours 6 -OutputDirectory 'C:\ProgramData\WindowsInventoryLite\client-data' -DebugLogPath 'C:\ProgramData\WindowsInventoryLite\client-data\_logs\debug-client.log'
        $legacyCommand | Should -Not -Be $newCommand
    }

    It 'Get-ExeVersion returns the real version even when the target also writes harmless text to stderr' {
        $fixturePath = Join-Path -Path $TestDrive -ChildPath 'fake-client-with-stderr-noise.cmd'
        Set-Content -LiteralPath $fixturePath -Value @(
            '@echo off'
            'echo 1.2.3-test'
            'echo harmless stderr banner from a hypothetical AV/EDR hook 1>&2'
            'exit /b 0'
        )

        Get-ExeVersion -Path $fixturePath | Should -Be '1.2.3-test'
    }

    # Root cause of a real production bug (2026-09-23): "installed version"
    # used to be tracked via a private client-version.txt marker file,
    # written only by this script's own Save-InstalledVersion, right after
    # THIS script performed an install/reinstall. The client's own
    # self-update mechanism (ApplySelfUpdateFromServerCore, C#) swaps the
    # exe and restarts the service through a completely separate .cmd/
    # schtasks path and never touches that marker - so a machine that
    # self-updated one or more times since its last GPO/WinRM deploy had a
    # marker frozen on a stale, older version than what was actually
    # running, making $needsInstall's comparison wrong (a misleading log
    # line at best, an unnecessary forced service stop/reinstall at worst).
    # Fixed by reading the ACTUAL currently-installed exe's real version via
    # Get-ExeVersion (the same mechanism already used for $packageVersion)
    # instead of a bookkeeping file only one of two update paths ever wrote.
    It 'no longer tracks the installed version via a private marker file (Get-InstalledVersion/Save-InstalledVersion are gone)' {
        Get-Command -Name Get-InstalledVersion -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Get-Command -Name Save-InstalledVersion -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
    }

    It 'Get-ExeVersion independently reports the real version of two different files with no shared/leaked state between calls' {
        $installedFixture = Join-Path -Path $TestDrive -ChildPath 'fake-installed-client.cmd'
        Set-Content -LiteralPath $installedFixture -Value @(
            '@echo off'
            'echo 0.6.0'
            'exit /b 0'
        )
        $packageFixture = Join-Path -Path $TestDrive -ChildPath 'fake-package-client.cmd'
        Set-Content -LiteralPath $packageFixture -Value @(
            '@echo off'
            'echo 0.7.0'
            'exit /b 0'
        )

        # Simulates the real deploy flow: the currently-installed exe's real
        # version is read via the same function, at the same call site
        # shape, as the new package's version - no separate bookkeeping file
        # for either side, so the two can never drift apart from each other.
        Get-ExeVersion -Path $installedFixture | Should -Be '0.6.0'
        Get-ExeVersion -Path $packageFixture | Should -Be '0.7.0'
    }

    It 'Get-ServiceEnvironmentToken returns an empty string when no Environment value is set' {
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeServiceNoToken'
        New-Item -Path (Join-Path -Path $registryRoot -ChildPath $serviceName) -Force | Out-Null
        Get-ServiceEnvironmentToken -ServiceName $serviceName -ServiceRegistryRoot $registryRoot | Should -Be ''
    }

    It 'Set-ServiceEnvironmentToken then Get-ServiceEnvironmentToken round-trips the token' {
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeServiceRoundTrip'
        New-Item -Path (Join-Path -Path $registryRoot -ChildPath $serviceName) -Force | Out-Null
        Set-ServiceEnvironmentToken -ServiceName $serviceName -SharedToken 'abc123' -ServiceRegistryRoot $registryRoot
        Get-ServiceEnvironmentToken -ServiceName $serviceName -ServiceRegistryRoot $registryRoot | Should -Be 'abc123'
    }

    It 'Set-ServiceEnvironmentToken with an empty token clears a previously-set value' {
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeServiceClearToken'
        New-Item -Path (Join-Path -Path $registryRoot -ChildPath $serviceName) -Force | Out-Null
        Set-ServiceEnvironmentToken -ServiceName $serviceName -SharedToken 'abc123' -ServiceRegistryRoot $registryRoot
        Set-ServiceEnvironmentToken -ServiceName $serviceName -SharedToken '' -ServiceRegistryRoot $registryRoot
        Get-ServiceEnvironmentToken -ServiceName $serviceName -ServiceRegistryRoot $registryRoot | Should -Be ''
    }

    It 'Set-RestrictedServiceRegistryKeyAcl removes BUILTIN\Users and grants only Administrators+SYSTEM' {
        $registryRoot = 'TestRegistry:\Services'
        $serviceName = 'FakeGpoServiceAcl1'
        $servicePath = Join-Path -Path $registryRoot -ChildPath $serviceName
        New-Item -Path $servicePath -Force | Out-Null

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

                $adminSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
                $adminAccount = $adminSid.Translate([System.Security.Principal.NTAccount]).Value
                $identities | Should -Contain $adminAccount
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
        $script:LogPath = Join-Path -Path $TestDrive -ChildPath 'test-deploy.log'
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

    It 'Remove-LegacyClientFiles is a no-op when the new service path IS the legacy path (no migration needed)' {
        $script:LogPath = Join-Path -Path $TestDrive -ChildPath 'test-deploy2.log'
        $legacyRoot = Join-Path -Path $TestDrive -ChildPath 'legacy2'
        New-Item -Path $legacyRoot -ItemType Directory -Force | Out-Null
        $legacyExe = Join-Path -Path $legacyRoot -ChildPath 'WindowsInventoryLiteClient.exe'
        Set-Content -LiteralPath $legacyExe -Value 'stub'

        Remove-LegacyClientFiles -LegacyRoot $legacyRoot -NewServicePath $legacyExe

        Test-Path -LiteralPath $legacyExe | Should -Be $true
    }

    It 'Get-ServiceBinaryPath returns the WMI PathName for an existing service' {
        Mock Get-WmiObject {
            return [pscustomobject]@{ PathName = '"C:\ProgramData\WindowsInventoryLite\client-data\WindowsInventoryLiteClient.exe" --server-url "https://example.local/api/v1/inventory"' }
        }

        Get-ServiceBinaryPath | Should -Be '"C:\ProgramData\WindowsInventoryLite\client-data\WindowsInventoryLiteClient.exe" --server-url "https://example.local/api/v1/inventory"'
    }

    It 'Get-ServiceBinaryPath returns null when the service does not exist' {
        Mock Get-WmiObject { return $null }

        Get-ServiceBinaryPath | Should -BeNullOrEmpty
    }

    It 'Remove-LegacyClientFiles does not delete client-version.txt when LegacyRoot and new path directory are the same' {
        $script:LogPath = Join-Path -Path $TestDrive -ChildPath 'test-deploy3.log'
        $bareRoot = Join-Path -Path $TestDrive -ChildPath 'bare-root'
        New-Item -Path $bareRoot -ItemType Directory -Force | Out-Null
        $versionFile = Join-Path -Path $bareRoot -ChildPath 'client-version.txt'
        Set-Content -LiteralPath $versionFile -Value '0.21.3'

        # Simulate operator passing -InstallPath back to the legacy bare root
        $newServicePath = Join-Path -Path $bareRoot -ChildPath 'WindowsInventoryLiteClient.exe'

        Remove-LegacyClientFiles -LegacyRoot $bareRoot -NewServicePath $newServicePath

        # The version file should NOT have been deleted since the new path is also in the same bare root
        Test-Path -LiteralPath $versionFile | Should -Be $true
    }
}
