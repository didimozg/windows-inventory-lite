# Server memory behaviour

Release 1.0.9 streams the WSUS offline scan file to each client through an
80 KiB buffer. The response keeps the same URL, authentication, filename,
content type, and Content-Length. Existing clients can use it without an update.

## CAB downloads

Before 1.0.9, each request to `/api/v1/client/wsus-cab-download` used
`File.ReadAllBytes`. Concurrent requests allocated one full CAB array each.
These arrays could remain in the large object heap after the requests ended,
until the next generation 2 collection. Regular inventory traffic did not
necessarily trigger that collection.

`DownloadWsusCab` now opens the file and calls `SendFileStream`. The handler
closes the file on success and when response writing throws, including a
client disconnect. It does not force garbage collection.

A controlled comparison used eight concurrent responses and a synthetic
64 MiB file. Managed memory while the responses were blocked changed from
about 513 MiB to about 1.4 MiB. After 1,000 subsequent inventory reports,
the previous implementation still held about 519 MiB; the streamed version
used about 6.9 MiB. These are measurements from an isolated test host, not a
memory limit or a prediction for a production fleet.

## Diagnostic logs during disk failures

The ingestion-rejection and software-attempt logs enforce age and count limits
before attempting filesystem writes. Their existing rewrite slack remains:
the in-memory count can temporarily reach the configured maximum plus the
larger of 10 percent or 50 entries. An unavailable log directory does not
disable those limits.

After a failed write, the server marks that log for a full rewrite. The next
successful write persists the retained snapshot. Events that have already
expired or exceeded the in-memory limit are not recovered. Log persistence
errors remain best-effort diagnostics and do not change the calling API's
authentication or ingestion response.

## Investigating continued growth

Compare the server process's Private Bytes and Working Set with its .NET CLR
Memory counters: Large Object Heap size, generation 2 collection count,
committed bytes, and reserved bytes. Also record handle count, thread count,
active connections, CAB size, and total inventory-report size.

Look for changes around scheduled WSUS scans, software-share scans, and AD
sync. A large Working Set alone does not establish that objects remain
reachable. If memory continues growing across full collections, compare two
process dumps to identify the retained objects and their roots.

The CAB streaming fix does not bound aggregate connection concurrency or
change the outbound KB/CAB downloader's in-memory buffering. Those remain
separate considerations when investigating another workload.

## Regression checks

The server's `--self-test` includes these checks in
`src/server/WindowsInventoryLiteServer.MemoryTests.cs`:

- Exact CAB body bytes, filename and length, with no body write over 80 KiB.
- File-handle release after a response-write exception.
- Age/count retention during 1,000 failed writes for each log.
- Recovery of the retained snapshot when disk access returns.

Run the normal server build and self-tests:

```powershell
.\src\Build-Server.ps1
.\build\WindowsInventoryLiteServer.exe --self-test
```
