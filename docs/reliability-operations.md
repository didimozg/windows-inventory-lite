# Reliability operations

Project version: 2.5.4. Both Windows agent targets use the same project version.

## Deployment confirmation

`clientVersion` is the version in the last genuine inventory report. A successful push records `expectedClientVersion`, framework-specific expected versions, `deploymentOutcome`, `deploymentState` and server timestamps separately. Uploaded copies of deployment fields are ignored. An older-version report leaves the pending marker in place; a matching report confirms deployment. Reports received before the installer returns are retained.

Installer outcomes are `updated`, `already-current`, `service-started`, `token-restarted`, or `completed-unverified` for older installers without an outcome marker. Job completion means that the installer finished, not that an inventory report arrived. An already-current deployment with a matching stored report does not add an awaiting-report badge. Existing historical optimistic patches cannot reconstruct their original version; the next real report replaces the old marker.

While a matching deployment is pending, the automatic scheduler avoids duplicate pushes for the configured reporting interval plus one hour, bounded to 2-25 hours. The suppression expires, does not apply to a newer package and does not block an explicit manual push. There is no new remote fresh-report command in this release; a restarted client reports immediately and an unchanged running client retains its schedule.

Global WinRM selection uses a saved WinRM account, enabled AD account/service identity, then the server identity. Explicit username/password overrides take precedence. An incomplete selected account fails validation; it is never silently replaced by another identity. The schedule status and persisted job expose a source label without a password.

## Memory measurement

Run Windows PowerShell 5.1 on the server host:

```powershell
.\src\Measure-ServerMemory.ps1 -IntervalSeconds 60 -Samples 20160 -OutputDirectory C:\Temp\wil-memory
```

Use `-ProcessId` if exactly one server process cannot be selected by name. The default duration is approximately 14 days. CSV files record UTC time, process identity/start time, private bytes, working set, handles, threads and optional managed-heap/Gen2 counters. Missing CLR counters are marked unavailable rather than zero. The script never forces garbage collection, restarts the process or changes server settings.

Each invocation uses a separate session ID and a ring of at most five 10 MiB files by default. Old files from that invocation are replaced when the ring wraps; other sessions are preserved. Budget disk space across repeated invocations. The sampler exits if the selected process terminates or its identity changes. Correlate samples with report/debug/job timestamps; client reports, credentials and request bodies are not copied into the measurements.

Private bytes and managed heap represent different aspects of memory use. See [Microsoft's .NET Framework counter reference](https://learn.microsoft.com/en-us/dotnet/framework/debug-trace-profile/performance-counters). A short sampler test does not establish a leak or confirm its resolution. Compare 7-14 days under representative activity and investigate retained objects if sustained growth remains.

## Offline backup and restore

Stop the server first. The explicit `-ServerStopped` switch acknowledges this requirement; the utility does not stop services itself.

```powershell
.\src\Backup-InventoryData.ps1 -DataPath C:\Inventory\server-data -ConfigPath C:\Inventory\server-config.json -BackupPath C:\Backups\wil-before-upgrade -ServerStopped -WhatIf
.\src\Backup-InventoryData.ps1 -DataPath C:\Inventory\server-data -ConfigPath C:\Inventory\server-config.json -BackupPath C:\Backups\wil-before-upgrade -ServerStopped
.\src\Backup-InventoryData.ps1 -Restore -BackupPath C:\Backups\wil-before-upgrade -DataPath C:\Recovery\server-data -ConfigPath C:\Recovery\server-config.json -ServerStopped
```

The backup includes all data files and configuration with a relative-path, size and SHA-256 manifest. It rejects reparse points, nested backup/data destinations, manifest traversal and changed or corrupt files. Existing restore targets are never overwritten. Backup directories allow the current identity, Administrators and SYSTEM. Treat backups as sensitive: the data can include plaintext legacy secrets as well as protected values. SHA-256 detects corruption; it does not authenticate a maliciously replaced backup.

DPAPI protection in this project uses LocalMachine scope. Restoring files on a different Windows installation does not migrate DPAPI keys. Re-enter/reissue protected credentials and tokens as needed on another host. This backup is not a full machine/system-state backup and does not recreate service registration, certificates, firewall rules or external GPO configuration. Validate restored reports/settings before replacing a working installation. Failed operations may leave partial new destinations; keep the original installation and inspect the failure before retrying into another new path.

## Monitor manufacturer aliases

Optionally place `monitor-manufacturer-aliases.json` in the server data directory:

```json
{"XYZ":"Example Brand"}
```

Use verified three-letter PNP codes and names up to 80 characters, with at most 256 mappings/64 KiB. Invalid files are ignored. Aliases affect dashboard responses only when the reported manufacturer is empty or equals the raw code; they do not change stored reports, raw codes, recognized manufacturers, models or approximate sizes. Response `reportedManufacturer` retains the original value when an alias is applied. File timestamp/length revisions trigger dashboard refresh. Do not map unknown codes to guessed brands.

## Reproducible browser checks

```powershell
npm ci
npx playwright install chromium
npm test
npm run test:browser
```

Browser tests serve the real dashboard against a local HTTP fixture and verify DOM actions, sorting, monitor counts, selection/clearing, HTTP settings save/reload, deployment badges, console errors and 17 views at 390/1440 pixels in both themes. They also measure the pager/button gap. Screenshots are written under `build/`, excluded from Git. CI runs these checks after Windows builds/self-tests.

The fixture is not a real AD/WinRM endpoint or SCM/LocalSystem installation. Production upgrades still require a representative Windows test-machine check. No deployment to working client machines is performed by these tests.

## Performance changes and limits

Package versions use EXE file resources with a bounded 32-entry path/size/write-time cache; old packages without resources retain the bounded `--version` fallback. Report loading now parses each file once per request and reuses those snapshots for activation grouping before redaction. No long-lived report/decrypted-key cache is introduced. Malformed/removed files remain isolated from valid reports.

A local synthetic 200-report, ten-iteration probe measured 464 ms before and 275 ms after the report-loading change. The fixture had empty license arrays; these are preliminary single-run timings, not a production capacity or memory benchmark.
