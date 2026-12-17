# Inventory delivery

Applies to project version 2.3.0 and later. Both Windows client framework targets use the same policy.

The service starts collection immediately. It writes the report locally before attempting delivery. A failed HTTP delivery retries the same serialized snapshot; retries do not repeat WMI collection or create a report queue.

There are at most four HTTP attempts per collection: the initial attempt and three retries after 30, 120 and 300 seconds, each with 0-5 seconds of jitter. Eligible failures are connection/name-resolution failures, timeouts, interrupted connections and HTTP 408, 429, 500, 502, 503 and 504. A timeout after the server accepted a report can cause duplicate delivery of the same snapshot. Report ingestion replaces the host snapshot rather than appending inventory records.

Authentication and validation errors, TLS trust failures and other permanent failures do not enter this retry loop. HTTP 401 clears the in-memory learned token when an enrollment token is configured; the next scheduled collection attempts enrollment again. Enrollment requests, share writes and local file writes do not use the inventory HTTP retry policy.

After retry exhaustion, the local report remains available and the next scheduled cycle collects a new snapshot. The local file is diagnostic storage, not a durable outbox replayed after restart. Only one collection runs at a time.

Service stop interrupts retry delays. It does not abort an HTTP request already in progress; the existing HTTP timeout is 30 seconds and the service stop wait is bounded at 25 seconds. The same retry policy applies to `--once`, which may therefore wait several minutes during a temporary outage. Debug logging records retry delays when enabled.

## Token-only redeployment

When an already-current GPO/WinRM deployment changes ingestion or enrollment tokens, it writes the service environment, stops the service, waits up to 40 seconds for Stopped, starts it and waits up to 40 seconds for Running. A failed transition fails deployment. An unchanged running service is left running; a stopped service is started. This path does not treat Running as proof that the server received an inventory report.

## Verification

Client executable self-tests exercise bounded retries, cancellation, permanent failures and a loopback HTTP fixture returning 503, 200 and 401. The fixture checks that every attempt carries the same report body. Deployment Pester tests verify service-control ordering, unchanged services and stop failure handling without changing installed services.

These tests do not replace a real SCM/LocalSystem upgrade test or prolonged production monitoring.
