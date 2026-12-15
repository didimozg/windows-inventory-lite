# Security notes and threat model

## Assets and boundaries

Protect inventory reports, activation and configured license keys, administrator sessions, ingestion/enrollment tokens, AD credentials, Windows deployment credentials, certificate private keys and signed agent packages. Boundaries are Windows client to HTTP/HTTPS listener, browser to management API, server to JSON storage, server to AD and server to remote Windows hosts over WinRM.

## Controls

- Require ingestion tokens and use HTTPS on untrusted networks. Management uses sessions or Basic Auth; an unconfigured administrator account is restricted to loopback and an allowed Host header.
- Apply source-IP login lockout, session expiry and browser Origin/Referer checks. Treat all report fields as untrusted display data.
- DPAPI-protect stored secrets and license keys. Restrict configuration, service registry environment and data ACLs to the intended service identity and administrators.
- Validate Windows deployment targets and quote command arguments. Pass credentials to child processes through stdin. Omit secrets from persisted deployment job summaries. IP-based WinRM pushes require explicit TrustedHosts consent.
- Limit request sizes, reject ambiguous HTTP framing, validate report collections and atomically replace reports under the report lock.
- Validate self-update hashes and enforce HTTPS/signatures according to configured client policy. Preserve the legacy Windows self-update version field during upgrades.
- Bound ingestion/debug log retention and deployment process timeouts. AD lookups run outside the report lock with a concurrency cap.

## Accepted limitations

Client names are self-asserted; ingestion tokens do not cryptographically bind a report to a machine identity. A source-IP change can be flagged for review. Enrollment possession establishes bootstrap trust, not machine identity. Reports and management must remain on a restricted network or behind an appropriately configured reverse proxy.

The collector intentionally reports Windows, Office and configured third-party product keys. Reveal endpoints require administrator access. Do not place credentials in free-text comments. A writable or compromised server can influence the license-key-source configuration and agent self-update trust boundary; restrict administrator and filesystem access.

The server uses a bounded-size custom HTTP parser and a thread pool. Connection concurrency is not globally capped; apply network-level access controls. Configured self-update signature enforcement remains an operator choice. Tests on this host do not prove deployment on every supported Windows/AD/WinRM environment.

Linux/SSH management, WSUS scanning and software installer distribution are absent from this branch. Historical changelog entries describe earlier releases and their former risks.
