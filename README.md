# Windows Inventory Lite

[![Release](https://img.shields.io/github/v/release/didimozg/windows-inventory-lite?display_name=tag)](https://github.com/didimozg/windows-inventory-lite/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/didimozg/windows-inventory-lite/ci.yml?branch=feature/windows-inventory-only&label=CI)](https://github.com/didimozg/windows-inventory-lite/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/didimozg/windows-inventory-lite)](./LICENSE)

Windows Inventory Lite **2.5.4** provides Windows inventory and agent management. Server, dashboard and Windows clients use one project version.

## Scope

The client collects hardware, operating system details, installed software, activation status and configured license keys. The server stores JSON reports and serves a dashboard with Clients, Hardware, Software and Licenses views. Active Directory supplies computer descriptions and deployment targets.

Agent management covers installation, removal, scheduled pushes and self-update of the Windows inventory agent over WinRM or GPO. Installed-software inventory remains available. This branch removes Linux agents, SSH deployment, WSUS scanning, update catalogs and remote software installation.

```mermaid
flowchart LR
    Agent[Windows inventory service] -->|Token-authenticated reports| Server[Windows inventory server]
    Browser[Dashboard] -->|Session or Basic Auth| Server
    Server --> Reports[JSON reports and license catalogs]
    Server -->|LDAP| AD[Active Directory]
    Server -->|WinRM agent deployment| Computers[Windows computers]
    Server -->|Agent package and self-update| Agent
```

## Equipment register

**Assets** provides manual equipment cards, inventory numbers, workplaces/rooms, responsible people and assignment/return history. Cards survive report deletion and failed scans. Start with a workplace, add equipment manually or from a reported computer/monitor, then assign it. See [equipment register](docs/equipment-register.md) for API, limits and backup behavior. Existing 2.4.0 agents can stay deployed.

## Requirements

- Server: Windows and .NET Framework 4.8.
- Windows client: separate .NET Framework 3.5 and 4.0 builds.
- Installation and build host: Windows PowerShell 5.1, an elevated shell for service and firewall changes, and the built-in C# compiler.
- WinRM or a GPO computer startup script for fleet deployment. The dashboard needs no IIS, database or frontend build system.

Node.js 24 and npm are needed only for development/browser regression tests; installed services do not require Node.js.

## Quick start

```powershell
.\src\Build-Server.ps1
$token = Read-Host 'Ingestion token (use the same value on clients)'
$admin = Get-Credential -UserName 'inventory-admin' -Message 'Dashboard administrator'
.\src\Install-Server.ps1 -ListenPrefix 'http://+:8080/' -OpenFirewall -Token $token -WebUsername $admin.UserName -WebPassword $admin.GetNetworkCredential().Password
```

Open `http://<server>:8080/`. Configure HTTPS before sending credentials across an untrusted network. Without dashboard credentials, initial management is restricted to `http://localhost:8080/` on the server itself.

Install a Windows client with the same token:

```powershell
$token = Read-Host 'Server ingestion token'
.\src\Install-Client.ps1 -ServerUrl 'http://<server>:8080/api/v1/inventory' -Token $token -IntervalHours 6
```

For GPO deployment, use `src/New-ClientGpoPackage.ps1` and `deploy/client/Deploy-ClientGpo.ps1`. Enrollment tokens can bootstrap per-machine tokens without embedding the shared ingestion token in SYSVOL. `src/Install-Wizard.ps1` provides interactive Windows installation and removal flows.

## Monitor pilot

The Windows agent reports monitor manufacturer, model and an approximate diagonal when EDID data is available. Expand a computer in Clients to see its monitors, or use Hardware > Monitors for grouped quantities and connected computers. A missing or failed scan is shown separately from a successful scan with no active monitors.

Run a local, read-only monitor scan without uploading inventory or changing services:

```powershell
.\build\WindowsInventoryLiteClient-net40.exe --monitor-pilot
# Use the net35 build on computers targeting .NET Framework 3.5.
```

Exit code 0 means monitor collection succeeded; 2 means partial or unavailable data. The pilot includes per-source WMI/registry diagnostics. See [monitor inventory](./docs/monitor-inventory.md) for field meanings and pilot limitations.

## Configuration and upgrade

Configuration uses installer parameters, client CLI arguments and `server-config.json`. `.env.example` documents the optional client token environment variables; the application does not load dotenv files.

This branch intentionally removes the retired APIs and background tasks. Existing data directories are not deleted by an upgrade. Old configuration fields are ignored; the server installer omits retired feature settings when saving configuration. Current builds are 2.5.4; existing 2.4.0 agents remain compatible with the equipment register. The inventory acknowledgement retains the legacy `config.update.version` field together with target-specific version fields so existing Windows agents can still discover their own update.

See [API reference](./docs/api-reference.md), [parameter reference](./docs/parameters-reference.md), [security notes](./docs/threat-model.md), [self-update signing](./docs/self-update-signing.md), [memory behavior](./docs/server-memory.md) and [version history](./CHANGELOG.md). Changelog entries before 2.0.0 describe the full-featured releases on the main line.

Inventory delivery retries temporary HTTP/network failures three times using the saved snapshot. Token-only redeployment restarts the service. See [client delivery behavior](docs/client-delivery.md) for delays, permanent failures and shutdown limits.

See [reliability operations](docs/reliability-operations.md) for deployment confirmation, Global credentials, memory measurements, offline backup/restore, monitor aliases and reproducible browser checks.

## Verification

```powershell
Import-Module Pester
Invoke-Pester .\tests
.\src\Build-Server.ps1
.\build\WindowsInventoryLiteServer.exe --self-test
.\build\WindowsInventoryLiteClient-net35.exe --self-test
.\build\WindowsInventoryLiteClient-net40.exe --self-test
node tests/dashboard-logic.test.js
node tests/dashboard-styles.test.js
```

Node.js and Pester are development dependencies. The installed services do not require them. The `.csproj` entry points delegate to the same build scripts and include all C# source files.

## License

[MIT](./LICENSE). Copyright (c) 2026 didimozg.

## Credits

Implemented by [Claude Code](https://claude.com/claude-code) (Anthropic), using these third-party agent/skill packs during development:

- [obra/superpowers](https://github.com/obra/superpowers) - brainstorming, planning, subagent-driven development, systematic debugging, and code review workflow.
- [affaan-m/ECC](https://github.com/affaan-m/ECC) - API design, frontend design, and verification-loop patterns.
- [anthropics/skills](https://github.com/anthropics/skills) - browser-based web app testing.
