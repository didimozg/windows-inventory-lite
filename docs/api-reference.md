# HTTP API reference

Server 2.5.4 serves Windows inventory and Windows agent management. See [all dispatch routes](./api-route-inventory.md) for the complete surface.

## Authentication

Management endpoints require a dashboard session or Basic Auth. If dashboard credentials are not configured, management is restricted to loopback and an allowed local Host header. Mutating browser requests must satisfy Origin/Referer checks. POST/PUT requests use `Content-Type: application/json`.

`POST /api/v1/inventory` uses `X-Inventory-Token` according to `RequireIngestionToken`. Enrollment (`POST /api/v1/client/enroll`) always requires the separate enrollment token. Agent self-update downloads always require a valid ingestion token. License-key sources and token-rotation values are included in an acknowledgement only for an authenticated client.

## Inventory

```json
{"computerName":"PC-001","clientVersion":"2.5.0","collectedAt":"2026-12-15T08:00:00Z","software":[{"name":"Example App","version":"1.0","publisher":"Example"}],"ramModules":[],"disks":[],"licenses":[]}
```

Optional collections must be arrays of objects; text fields must have valid types. Minimal older reports are accepted. The server merges current AD/manual descriptions and sticky USB state under a lock and atomically replaces the report file. Inventory acknowledgements contain `status`, `config.intervalHours`, and authenticated license-key sources. When enabled, self-update information remains under `config.update`, including `version`, `versionNet35`, `versionNet40`, hashes, signatures and HTTPS metadata.

Monitor-enabled agents add `monitors` and `monitorCollectionStatus` (`ok`, `partial`, `unavailable`). Manufacturer/model and `diagonalInches` are optional per monitor; diagonal is approximate. At most 32 monitor objects are accepted. Optional `monitorCollectionDiagnostics` contains per-source status/count/reason. Registry observations may carry `present:true` and `active:null`. Old reports without these fields remain valid. The server records `monitorObservedAt` and marks retained observations with `monitorDataStale` after a failed or legacy scan. See [monitor inventory](./monitor-inventory.md).

Client lists, shared activation-key groups, description edits, deletion, license catalog CRUD and registry license-key-source CRUD remain available. Client deletion removes inventory data and does not uninstall the Windows service. Key-reveal responses are sensitive and require administrator authentication.

## Windows agent management

`POST /api/v1/client-install` and `POST /api/v1/client-uninstall` accept a target list and Windows credentials. Mode is Windows only; the legacy `force-windows` value is accepted. Non-Windows modes are rejected. IP targets require explicit `addToTrustedHosts` consent. Credentials are sent to child processes through stdin and are omitted from persisted job summaries.

```json
{"targets":"PC-001\nPC-002","mode":"windows","serverUrl":"https://inventory.example.local/api/v1/inventory","winRmAuthMode":"global","force":false,"addToTrustedHosts":false}
```

The accepted response includes `jobId`. Poll `GET /api/v1/client-install/{id}` for status and results. `GET /api/v1/client-install` lists retained agent deployment jobs. Installed-agent updates, schedules and stored Windows update credentials refer to the inventory agent itself.

Package endpoints publish Net35/Net40 Windows agents and the GPO package. `GET /api/v1/client-package/update-download?target=net35|net40` serves the requested self-update executable. Older Windows agents retain the shared version field needed to discover updates.

## Settings and logs

Server settings cover listener ports, HTTPS/HSTS, inventory staleness, USB indicators, AD descriptions/import OUs, Windows reporting interval, self-update opt-in, administrator sessions, token rotation and log retention. Dedicated routes manage certificates, credentials, schedules, ingestion/enrollment tokens and per-machine tokens.

Retained logs cover Windows agent deployment jobs, ingestion rejections and debug output. Clear-log operations affect only their named log. Certificate history remains available.

## Limits and removed routes

Headers are limited to 64 KiB and request bodies to 16 MiB. A body must match Content-Length. Duplicate framing headers, unsupported Transfer-Encoding and truncated bodies return 400. Unknown routes return 404. Linux inventory/SSH, WSUS, software job polling and installer catalog routes are absent in this branch.

## Deployment report confirmation

Ingestion sets server-owned `lastInventoryReceivedAtUtc` and removes `lastInstalledAtUtc` from incoming payloads. A successful WinRM push patches the stored version and sets the pending marker only if no genuine matching-version report was accepted since that target's deployment started. The comparison uses server receipt time, not the client clock. Existing pending markers from older server versions clear on the next accepted inventory report; the update does not infer past delivery from old report timestamps.

## Deployment confirmation fields

`clientVersion` remains the last reported version. Server-owned `expectedClientVersion`, `deploymentOutcome`, `deploymentState`, `lastDeploymentStartedAtUtc` and `lastInstalledAtUtc` track the separate deployment expectation. Client-supplied copies are ignored; an older report cannot clear a pending expected version. Global credentials resolve saved WinRM, enabled AD, then service identity; manual pairs override them and incomplete selected pairs return 400. See [reliability operations](reliability-operations.md) for suppression bounds, migration and diagnostic limits.

## Equipment and workplaces

Authenticated GET/POST `/api/v1/assets` and `/api/v1/workplaces`, GET/PUT card routes, and POST `/api/v1/asset-transfers` manage the independent equipment register. Mutations require the last-read integer revision; conflicts return 409 without overwriting another edit. History and captured observations survive client report changes/deletion. See [equipment register](equipment-register.md) for payloads, source receipt checks, limits and retention.
