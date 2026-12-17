# Equipment and workplace register

Introduced in project version 2.5.0. Use **Assets** in the dashboard, then **Equipment** or **Workplaces**. Existing 2.4.0 Windows agents remain compatible; this feature does not require new agent inventory fields.

## Daily use

1. Create a workplace with its name, site/building, room and optional default responsible person. A workplace may be shared; the responsible value is free text, not an AD identity import.
2. Create equipment manually or select a reported computer and either its system unit or an individual monitor observation. **Use reported values** fills starting card fields explicitly. A reported monitor seeds a monitor card; a system unit seeds a desktop/laptop card. Other peripherals are entered manually.
3. Enter a name, type, inventory number, state, manufacturer/model, optional manufacturer serial and notes. Inventory numbers are unique ignoring case and surrounding whitespace. Only draft cards may have an empty inventory number. Serial numbers and models need not be unique: identical monitors remain separate cards.
4. Use **Assign / transfer** to choose a workplace, a person, or both and enter a reason. Selecting a workplace in the UI suggests its default person; you may change or clear that value. Leave both targets blank to return the item to storage.
5. Use **History** to inspect closed/current assignments, return reasons and recent card actions. A transfer closes the previous assignment and appends the next one. Workplace name/room snapshots remain in past assignments even if the workplace is edited later.
6. Open **Workplaces** and click its asset count to see exactly the currently assigned equipment. Search includes inventory number, computer, serial, room, person, site/building, equipment text and notes. Type/state filters, sorting and 20-row pagination apply to the equipment table.
7. Export the filtered register to CSV, or export an individual asset's assignment history. Exports include stable IDs and cover all matching rows, not just the visible page. Spreadsheet formula prefixes are escaped as text.

States are draft, active, spare, repair, lost and retired. Return assigned equipment before retiring it. Transfer/return all items before archiving a workplace. There is no destructive card/history deletion endpoint. A repair/lost state does not silently change responsibility; record the physical transfer separately when needed.

## Manual facts and agent observations

Cards use server-generated IDs that do not depend on computer name, IP, WMI instance or serial. Manual fields and captured observations are separate. Later reports never overwrite a card or assign it to the currently logged-in user. Report deletion, a failed monitor scan or computer rename does not delete equipment or its history. Links captured from computer names are not automatically relinked after a rename.

A source snapshot keeps the reported manufacturer/model/serial and source timestamps. Last-known monitor data retains its original observation age and last-known flag; a later failed report must not make it look freshly observed. The UI flags unavailable linked reports. Approximate diagonals remain observation facts rather than nominal/model-based guesses.

When seeding from an ingested report, send its current server receipt timestamp as sourceReceiptAtUtc. Monitor selections also require sourceCollectedAt and sourceMonitorIndex. The server rejects changed observations, including updates inside the same client timestamp second. Reload the page before selecting again. Two identical monitor entries are numbered separately in the selector; existing candidate links are shown as a reminder, never merged automatically.

## Persistence and concurrent editing

The register is stored in `DataPath/_register/equipment.json`, outside per-computer report files. One server process must own a data directory. Every mutation reads, validates and atomically replaces an independent snapshot under the register lock. IDs, created timestamps and observation seeds are server-owned. Files are not cached as mutable long-lived register objects.

A global integer revision provides optimistic concurrency. Forms retain the revision at opening. If another session changes anything first, saving returns 409 and keeps the entered values visible. Reload and reopen the card, review the changes and save again; the UI never automatically retries a conflicting mutation. While a request is pending, register controls are disabled. A timeout can occur after a commit, so reload before retrying.

An unreadable, damaged or unsupported register fails closed; it is never replaced with an empty file. Restore a verified backup before editing. The first register write creates the new directory; there is no report migration or automatic bulk card creation on upgrade.

Bounds: 5000 assets, 1000 workplaces, 20000 assignment records and a 16 MiB snapshot. The latest 1000 audit actions are retained. Assignment history is not silently truncated; capacity errors require planning export/storage/archival before further additions. The audit records the configured dashboard account (or local-admin), not the identity of each person sharing that account. Full field-by-field revision history and an employee directory are outside this first release.

## API

All routes use existing management authentication, Origin/Referer checks and JSON validation. POST and PUT bodies must carry the last-read integer revision. Unknown fields, invalid enums, incomplete required values and duplicate inventory numbers are rejected before persistence. Actor names and timestamps come from the server.

| Method | Route | Behavior |
|---|---|---|
| GET | `/api/v1/assets` | Full coherent register snapshot, including assets, workplaces, assignments and recent audit |
| GET | `/api/v1/workplaces` | The same aggregate snapshot |
| GET | `/api/v1/assets/{id}` | Card, current revision and this asset's assignment history |
| GET | `/api/v1/workplaces/{id}` | Workplace, current revision and its assignment history |
| POST | `/api/v1/assets` | Create a card |
| PUT | `/api/v1/assets/{id}` | Replace editable card fields; preserve ID, created time and source snapshot |
| POST | `/api/v1/workplaces` | Create a workplace |
| PUT | `/api/v1/workplaces/{id}` | Replace editable workplace fields |
| POST | `/api/v1/asset-transfers` | Transfer or return an asset with a required reason |

PUT uses the full editable representation rather than PATCH, matching existing management routes and method guards. Supply name/type/state/inventory number on asset updates and all optional fields you want to retain; omitted optional editable fields become empty. Observation links cannot be changed through ordinary card editing.

Example create body:

```json
{"revision":0,"name":"Desk monitor","type":"monitor","inventoryNumber":"MON-001","state":"active","manufacturer":"Example Brand","model":"Example Panel","serialNumber":"","notes":""}
```

Example transfer (use IDs returned by the server and the latest revision):

```json
{"revision":2,"assetId":"<asset-id>","workplaceId":"<workplace-id>","responsible":"Example Person","reason":"Initial assignment"}
```

Responses are the committed register snapshot. Errors use 400 for invalid input, 404 for missing records, 409 for revision/invariant conflicts, 503 for unavailable storage and 405 for unsupported methods.

## Backup and verification

The offline backup utility includes the nested register automatically. Its round-trip test now includes cards, stable IDs, a revision and closed assignment history. See [reliability operations](reliability-operations.md) for host-bound DPAPI/configuration caveats and restore into new destinations.

Server self-tests cover number uniqueness, drafts, transfers/returns, retirement/archival guards, identical/missing-serial monitors, stale observations, report deletion/restart, simultaneous writers, failed persistence and damaged files. Browser tests run against an actual loopback server with a temporary data directory, genuine inventory ingestion and normal server shutdown. They cover card creation/editing, workplace drilldown, transfers/returns, history, exports, formula escaping, conflicts, pagination/filtering/sorting, retirement and report deletion. The layout sweep checks both themes at 390/1440 px, form gaps and input bounds. Production service deployment remains a separate test-machine step.

```mermaid
flowchart LR
  Agent[Agent reports] --> Reports[Per-computer JSON]
  Reports -->|Explicit starting snapshot| Register[Equipment register]
  Admin[Authenticated dashboard] -->|Revision-checked edits and transfers| Register
  Register --> Cards[Equipment cards and workplaces]
  Register --> History[Assignment history and recent actions]
  Register --> Backup[Offline verified backup]
```
