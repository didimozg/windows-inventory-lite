# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

**Versioning:** server and Windows client use one project version from 2.3.0 onward. Earlier entries retain their historical component versions.

## [2.5.4] - 2026-12-16

Server/dashboard and Windows client 2.5.4.

- Use shared sortable header styling, direction indicators and keyboard controls throughout the dashboard, including nested software tables and the equipment register.
- Sort client and software versions by numeric components and keep missing or invalid timestamps last.
- Preserve linked/detected license lists across redraws; sort license counts and ingestion-log host/client fields.
- Keep the Licenses Sources tab selected after navigation and reload through its canonical URL.
- Add sorting to saved job history, enrolled computers and certificate history without changing administrative actions.
- Wrap long job messages and size nested attempt tables within the results table so they do not push output columns out of view.
- Check populated tables, expanded lists, column alignment and responsive layout in both themes with browser regression tests.

## [2.5.3] - 2026-12-16

Server/dashboard and Windows client 2.5.3.

- Standardize Hardware numeric cell styling and keep Machines as a plain count in every table; group labels expand computer lists.
- Normalize legacy numeric capacity strings before grouping/sorting disks and RAM; display missing RAM capacity as Unknown and keep unknown sort values last.
- Make all Hardware sort headers keyboard-accessible with synchronized sort indicators.
- Verify both sort directions for all 13 Hardware columns, expansion, counts, pagination and layout in both themes at narrow/wide widths.

## [2.5.2] - 2026-12-16

Server/dashboard and Windows client 2.5.2.

- Show a plain numeric Machines count for Hardware monitor groups and expand/collapse the computer list by clicking the monitor model, matching the other Hardware tables.

## [2.5.1] - 2026-12-16

Server/dashboard and Windows client 2.5.1.

- Use Machines for the Hardware monitor column and machine/machines for its expandable list label, matching the other Hardware tables.

## [2.5.0] - 2026-12-15

Server/dashboard and Windows client 2.5.0. Existing 2.4.0 clients remain compatible; the asset register is maintained by the server.

- Add an equipment/workplace register with stable IDs, unique inventory numbers, optional links to computer/monitor observations and separate manual card fields.
- Record assignment transfers/returns with reasons and history; prevent retirement or workplace archival while equipment remains assigned.
- Add revision conflict checks and atomic independent persistence, equipment search/filtering, CSV export and dashboard card/history forms.

## [2.4.0] - 2026-12-15

Server/dashboard and Windows client 2.4.0.

- Keep reported and expected client versions separate during deployment; preserve pending confirmation across old-version reports and accept genuine early acknowledgements.
- Record structured installer outcomes and bound automatic duplicate-push suppression while awaiting a matching report.
- Share Global credential resolution across manual and scheduled actions, reject incomplete accounts and show the selected source without secrets.
- Read package versions from file resources with a bounded invalidating cache; parse report snapshots once per request for activation grouping and client lists.
- Add a bounded PowerShell memory sampler and offline SHA-256 backup/restore utility with new-destination restore and preview support.
- Add optional server-side PNP manufacturer aliases without changing raw observations.
- Extract deployment, credential, package metadata and report snapshot code into server partial files.
- Add locked Playwright tooling and real-browser CI regression checks for actions, settings, monitors and 17 dashboard views in narrow/wide light/dark layouts.

## [2.3.0] - 2026-12-15

Server/dashboard and Windows client 2.3.0.

- Retry transient inventory delivery failures three times using the same collected snapshot, with bounded backoff and jitter. Service shutdown cancels retry waits.
- Handle HTTP authentication failures explicitly without retrying invalid credentials; retain enrollment recovery after HTTP 401.
- Restart an already-current service when deployment changes its tokens, and wait for the service to stop before starting it again.
- Add regression tests for retry limits, cancellation, permanent rejection and token-only redeployment.

## [2.2.1] - 2026-12-15

Server/dashboard 2.2.1; Windows client remains 0.22.0.

- Keep a new-version inventory report that arrives before the WinRM installer finishes instead of marking it AWAITING REPORT again.
- Record server-owned receipt timestamps and compare them with each target deployment start; client clocks, old-version reports and optimistic version patches do not confirm a deployment.
- Refresh client rows when receipt time, version or pending-deployment state changes, including changes within the same timestamp second.
- Add regression coverage for early/late reports, old snapshots and client clock skew.

## [2.2.0] - 2026-12-15

Server/dashboard 2.2.0; Windows client 0.22.0.

- Add a Hardware monitor summary grouped by manufacturer, model and approximate diagonal, with separate monitor/computer counts, expandable per-computer quantities, sorting, search, pagination and CSV export.
- Distinguish successful empty scans, unavailable providers, legacy reports and last-known observations in the Hardware coverage summary.
- Add present-device SetupAPI/registry EDID fallback when WMI is unavailable, empty or incomplete; validate EDID headers/checksums and correlate device instances to avoid duplicates.
- Include per-source collection diagnostics in reports and monitor-only pilots. Pilots inspect both WMI and registry sources; ordinary collection uses fallback only when needed.
- Preserve disconnected-device exclusion, unknown dimensions, client framework targets and existing self-update compatibility.

## [2.1.0] - 2026-12-15

Server/dashboard 2.1.0; Windows client 0.21.0.

- Collect active monitor manufacturer, model and approximate physical diagonal from WMI EDID data; retain optional product codes and serial numbers without querying desktop resolution.
- Add a read-only `--monitor-pilot` client command that prints only monitor inventory JSON and does not contact the server or change services.
- Display monitors in expanded Clients details and include manufacturer/model in the existing search.
- Validate optional monitor fields, distinguish failed and empty scans, and retain last-known observations with a stale marker when a scan fails or an older client reports.
- Bound WMI enumeration and monitor output, preserve both client framework targets, and add collector, ingestion and rendering regression tests.

## [2.0.2] - 2026-12-15

Server/dashboard 2.0.2; Windows client remains 0.20.0.

- Remove the obsolete selection header from Clients so its ten headings align with the ten row cells.
- Redraw paginated tables immediately after a sort click, while resetting the selected page to the first page.
- Restore Clients sorting by installed software count, Windows activation and the Office activation dashboard shortcut.
- Add regression tests for Clients sort keys and immediate ascending/descending redraws.

## [2.0.1] - 2026-12-15

Server/dashboard 2.0.1; Windows client remains 0.20.0.

- Restore pagination and shared dashboard styles hidden by a malformed CSS comment after retired feature styles were removed.
- Let WinRM credential panels shrink on narrow screens and wrap toolbar buttons and long debug-log paths within their container.
- Add spacing below pagers and a CI check that rejects malformed CSS comments and unbalanced blocks.
- Restore Windows update selection, select-all and clear-selection controls after SSH options were removed; add a selection regression test.

## [2.0.0] - 2026-12-15

Windows-only branch. Server 2.0.0; Windows client 0.20.0. Component versions remain independent.

- Remove Linux agents, SSH deployment/tools and their build/install/test paths.
- Remove WSUS scanning, update catalogs, software repository access and software installer jobs from server, Windows client, dashboard and configuration.
- Retain installed-software inventory, hardware, activation, licenses, AD, Windows agent deployment through WinRM/GPO, agent schedules and self-update.
- Reduce the Windows agent to its inventory timer and preserve self-update acknowledgement compatibility for deployed Windows agents.
- Update public documentation and CI for this branch. Existing data directories are not deleted during upgrade.

## [1.0.10] - 2026-12-06

Server 1.0.10; Windows client 0.18.2; Linux client unchanged at 0.3.0.

- Publication: exclude local agent instructions, internal plans and specifications; retain public API and operations documentation.

- Server: preserve current WSUS, AD description and sticky USB fields during concurrent report updates; atomically replace report files.
- Server: follow bounded, validated Microsoft HTTPS redirects for WSUS CAB downloads; reject incomplete or ambiguous HTTP request framing.
- Server/dashboard: reject malformed report collections and tolerate malformed collections already on disk; wrap navigation and subtabs on small screens.
- Windows client 0.18.2: serialize learned-state read/merge/write across service timers and atomically replace the cache file.
- Build/docs: require .NET Framework 4.8 for the server, restore functional MSBuild entry points, correct token/bootstrap examples and configuration/API documentation. Windows client .NET 3.5/4.0 support is retained. Linux client remains 0.3.0.

## [1.0.9] - 2026-12-06

### Fixed

- Stream `wsusscn2.cab` to clients through an 80 KiB buffer. Each concurrent scan download previously allocated the entire CAB on the server's large object heap, where the array could remain until a generation 2 collection after the transfer ended.
- Enforce ingestion-rejection and software-attempt log retention before filesystem writes. Persistent disk errors no longer bypass the in-memory limits. The next successful write restores the retained snapshot, including events received during the outage.

### Tests

- Add server regression checks for bounded CAB writes, exact content and headers, file-handle cleanup after a failed response, and both logs' retention and recovery during disk failure.
- Remove calendar-date and clock-resolution dependencies from two existing server self-tests. Restore scratch registry ACLs after permission tests so non-elevated Pester runs can clean up their own keys.

### Release

- Server/dashboard version **1.0.9**. Windows client remains **0.18.1** and Linux client remains **0.3.0**; client source and the committed Linux binary are unchanged.
- Document the server's memory behaviour and diagnostics in `docs/server-memory.md`. The client protocol is unchanged.

## [1.0.8] - Test coverage: ReadRequest limits, license-key-sources CRUD, dashboard JS, and installer timeout/kill/cleanup

Closes the last 4 items from the external security audit's Tests section - the only ones left after `[1.0.5]`'s auth-rejection round.

### Added

- **`ReadRequest`'s two size limits (64 KB headers, 16 MB body) now have a test each** - previously only the separate "connection closed mid-read" cases did. A caller that silently stopped enforcing either limit (unbounded memory growth) would have gone undetected before this.
- **The license-key-sources HTTP handlers now have real tests.** The existing `TestLicenseKeySourcesCrudRoundTrip` only ever exercised the storage layer (`Load`/`SaveLicenseKeySources`) - none of the 4 real handlers (`SendLicenseKeySources`/`CreateLicenseKeySource`/`UpdateLicenseKeySource`/`DeleteLicenseKeySource`) had a single test calling them. New tests cover the full create/list/update/delete cycle, 404 for an unknown id on update and delete, and that an invalid create (missing `product`, an unsupported `registryHive`) is rejected with 400 and persists nothing.
- **`app.js` now has real behavioral tests, not just the pre-existing `node --check` syntax check.** A new `tests/dashboard-logic.test.js` requires the real, unmodified `app.js` under Node against a minimal hand-rolled stub `document`/`window`/`fetch` (a single Proxy-based stub element absorbs any DOM method/property the bootstrap happens to touch, so the whole file's top-level setup runs without throwing, without a jsdom dependency - this project has never had an npm dependency and this round doesn't start). `app.js`'s own change for this is a one-line, browser-inert `module.exports` guard at the very end (`typeof module !== 'undefined'` is always false in a real browser). 19 tests cover `escapeHtml`/`escapeHtmlOrEmpty`/`text` (the dashboard's XSS defense), `isStale`, `safeId`, `versionSortKey`, `formatFileSize`, `formatInstallDate`, `formatDateTime`, `applySort`, and `paginate`. Wired into CI as its own step.
- **`RunOneJob`'s real install-and-wait path (timeout, kill, cleanup) now has tests.** The two existing `RunOneJob` tests only ever exercised the hash-verification branch, which returns before `Process.Start` is ever reached. Three new tests use a real copy of the local `powershell.exe` as the "installer" (a real PE image, unlike the two existing tests' garbage bytes) so `Process.Start`/`WaitForExit`/exit-code handling, and for the timeout case `CloseMainWindow`/`Kill`, all run for real: an installer that exits 0 quickly reports success and deletes its downloaded copy, one that exits nonzero reports the real exit code and still deletes its copy, and one that outlives its timeout gets killed, reports "did not exit... and was terminated", and still deletes its copy. `RunOneJob` gained an overload taking `installProcessTimeoutMs`/`gracefulShutdownGraceMs` so tests can use small values instead of the real 30-minute/15-second constants - every production call site keeps calling the original 2-argument signature unchanged.
- **`Collect()`/`CollectAndSave()` - the client's actual top-level inventory-collection orchestration - now have a test each.** Neither had ever been called by a test before, despite being the single most central thing this client does. Runs against this machine's real WMI/registry data (no mock-WMI layer exists in this codebase), checking structural shape (every expected field present, with a sane type) rather than exact values, which differ per machine.

### Notes

- `RunOneJob`'s new overload is additive and behavior-preserving for every real call site - no client functionality changed, so the client version is not bumped (consistent with this project's own stated policy that the client version tracks functionality changes, not test-only ones).
- Server self-tests: 558 -> 562 (4 new: 2 `ReadRequest`, 2 license-key-sources). Client self-tests: 83 -> 88 both targets (5 new: 3 `RunOneJob`, 2 `Collect`/`CollectAndSave`). New: 19 Node-based dashboard tests (`tests/dashboard-logic.test.js`), now run in CI. Pester unaffected (222/222) - no `.ps1` touched.
- Version: patch-only per this project's own standing rule.

## [1.0.7] - M3: close the DNS-rebinding gap in the no-password/loopback admin path

### Fixed

- **A loopback request is no longer automatically trusted as admin while Basic Auth is unconfigured, regardless of its Host header.** `IPAddress.IsLoopback` cannot by itself distinguish a real local admin from an attacker's page whose domain has just been DNS-rebound to `127.0.0.1` - the admin's own browser (this convenience mode's whole premise is that the admin is physically on the server's console/RDP session) would send a same-origin-looking request that nonetheless lands on the loopback interface. The browser's Host header still carries the attacker's original domain name regardless of what DNS currently resolves it to, so `IsWebRequestAuthorized`'s no-password branch now also requires the Host header (when present) to be `localhost`, `127.0.0.1`, `[::1]`, or this machine's own name. A missing Host header (a non-browser local caller, e.g. a local script) is still trusted, the same reasoning this file's CSRF checks already use for a missing Origin/Referer.

### Notes

- Closes the DNS-rebinding half of the external security audit's M3 finding. The other half - "any local user on the same host is trusted," "anything proxied through a reverse proxy on the same host inherits that trust" - is correctly a by-design trade-off of what the no-password convenience mode IS, not a gap: closing it would mean requiring a password always. See `docs/backlog.md` and `docs/threat-model.md` for the full reasoning.
- Live-verified on a real scratch server via Playwright, not just self-tested: a plain `http://localhost:PORT/` browser session still loads the full dashboard with no password prompt, confirming the legitimate no-password/console-admin flow is unaffected by this change.
- Server self-tests: 557 -> 558 (1 new, covering the rejection case and all three still-trusted Host values in one test). Client unchanged. Pester unaffected.
- Version: patch-only per this project's own standing rule.

## [1.0.6] - Closed the H1 round's 4 remaining follow-up items: a legacy-endpoint retirement switch, a dashboard label fix, and lock-free hashing

### Added

- **`disableLegacySoftwareRepositoryConnection` setting (default `false`).** `GET /api/v1/client/software-repository-connection` (deprecated since 1.0.2, still fully live for clients that haven't upgraded) now logs a distinct debug-log line naming the caller's source IP on every call, and once an admin has confirmed from that log that nothing is still using it, setting this to `true` via `POST /api/v1/server/settings` makes the endpoint return `404` instead of the plaintext share credential. Deliberately not a dashboard checkbox - a one-time, deliberate retirement action, not something to flip by accident. Does not remove the endpoint itself, so it stays reversible.

### Fixed

- **Dashboard ingestion-rejections view no longer mislabels the AD-gate's rejection reason as generic "Token mismatch."** `app.js`'s reason cell was a 2-way check (`"missing"` vs. everything else shown as "mismatched"); the AD-gate's own real rejection text ("...has no matching AD computer object") fell through to the generic label, so a real attack signal (someone already holding a valid `EnrollmentToken`, trying fabricated computer names) read as routine noise. Now shows the server's own reason text directly for anything that isn't one of the two known short codes.
- **Hashing a software-distribution file no longer happens while holding the catalog's lock.** `UpdateSoftwareCatalogEntry` now hashes before taking `spec.Lock`, matching `CreateSoftwareCatalogEntry`'s existing pattern. `PerformWsusKbDownload` now hashes before taking `windowsUpdatesLock` (`ApplyWsusKbDownloadResultToEntry` takes the hash as a parameter instead of computing it itself). `BackfillMissingContentSha256` - the one path that can hash several large files in a single pass - got a real 3-phase rewrite: find which entries are missing a hash (locked, in-memory only) -> hash all of them with no lock held -> re-load fresh and apply only to entries still missing a hash once the lock is re-taken, so a concurrent save or delete during the unlocked hashing phase can't produce a stale write. All three previously could block every concurrent job-poll request for this catalog for as long as a 0.5-1.5 GB file took to hash.

### Notes

- Rotating the software-repository credential (the other item from this same follow-up list) turned out not to need a code change at all - `ConfigureSoftwareRepositoryCredentials` (Settings > Credentials) already lets an admin set a new one at any time. Noting it here since nothing had pointed at it explicitly before.
- Server self-tests: 555 -> 557 (2 new, covering the retirement switch's settings round-trip and 404-when-disabled behavior). The 3 lock-related fixes were verified by confirming each function's EXISTING self-tests still pass unmodified after the restructuring (none of them assert on timing/locking directly, so no new tests were needed there) - full suite re-run, 557/557. Client unchanged (83/83 both targets - no client code touched). Pester unaffected (no `.ps1` touched).
- Closes all 4 items from the H1 round's own "Follow-up items this review surfaced" list (see `[1.0.2]` above and `docs/backlog.md`).
- Version: patch-only per this project's own standing rule.

## [1.0.5] - Auth-rejection self-tests for the 7 client-facing endpoints that had none

### Added

- **7 new self-tests, one per pre-admin-gate client endpoint that was never tested for its own auth-rejection path.** The external audit's Tests section noted that "about 40 of 90 handlers" lack coverage, named "endpoints with credentials" as a priority. Looking closer: every admin/dashboard route shares a single `IsWebRequestAuthorized` gate in `HandleClient` (already extensively tested independently - session cookies, Basic Auth, lockout, loopback-without-password, etc.), so the real gap was narrower and sharper than "90 routes" - it was the ~14 client-facing endpoints `HandleClient` dispatches *before* that gate, each hand-rolling its own token check rather than sharing one. 7 of those 14 already had a dedicated rejection test (`SendSoftwareDownload`, `DownloadClientPackageUpdate`, `DownloadLinuxClientPackageUpdate`, `DownloadWsusCab`, `ReceiveWsusScanResults`, `ReceiveSoftwareJobStart`, `EnrollClient`); the other 7 - `ReceiveInventory`, `ReceiveLinuxInventory`, `ReceiveLinuxServiceStatus`, `SendWindowsUpdateJobs`, `SendThirdPartySoftwareJobs`, `ReceiveSoftwareJobResults`, `SendSoftwareRepositoryConnectionInfo` - were called by dozens of existing self-tests for their data-handling behavior but never once for "what happens with no token or a wrong one." All 7 passed on the first run - this is new regression coverage, not a bug fix - but a future change to any of these handlers (or a new endpoint added in the same pre-gate spot) now has a test that fails loudly if the auth check gets dropped or miswired.

### Notes

- `ReceiveInventory`/`ReceiveLinuxInventory`/`ReceiveLinuxServiceStatus` gate on `options.RequireIngestionToken` (on by default once a `Token` is configured, off otherwise - a deliberate low-sensitivity exception for basic inventory submission, see `SendSoftwareRepositoryConnectionInfo`'s own code comment for why the others don't get this exception); their 3 new tests explicitly set `RequireIngestionToken = true` to exercise the rejection path meaningfully. The other 4 always require a valid token regardless of that setting (job assignments and the repository credential are not "low-sensitivity").
- Server self-tests: 548 -> 555 (7 new, all passing). No other behavior changed. Client self-tests unchanged (83/83 both targets - no client code touched). Pester unaffected (no `.ps1` touched).
- Still open from the audit's Tests section, not attempted this round: `app.js` has no automated tests at all (CI only checks syntax - see the `[1.0.4]` entry below for the one crash-related fix this round made there); the dashboard's own `ReadRequest` size/timeout limits and the admin-gated CRUD endpoints (license-key-sources, etc.) remain uncovered; the Windows client's own inventory-collection and installer-execution paths (timeout, kill, cleanup) remain uncovered.
- Version: patch-only per this project's own standing rule.

## [1.0.4] - Dashboard fault isolation: one client's malformed report no longer breaks the whole page for every admin

### Added

- **`app.js` now isolates rendering failures instead of letting one bad report take down the entire dashboard.** Closes the second half of the external security audit's M4 finding: `render()` used to call its ~9 section renderers (dashboard tiles, Clients table, Software table, Hardware page, Licenses, ...) back to back with no isolation - a single client report with an unexpected field shape (wrong type, missing nested object) threw inside one of them and silently aborted every renderer after it in the same pass, including the view-visibility toggles at the end of `render()`, which could leave the wrong tab's panel on screen. A new `renderSafely(label, fn)` wraps each of those calls in its own try/catch, logging the failure to the console (`Dashboard render step "<label>" failed: ...`) instead of propagating it.
- **The Clients table additionally isolates failures per row.** `renderClientsTable`'s per-client row-building logic (by far the richest, most client-controlled-data-dependent of the render steps) is wrapped in its own try/catch: a malformed report now renders as a single-column "Could not render &lt;name&gt; - its report has an unexpected shape. See the browser console for details." row instead of silently dropping every other, well-formed row below it in the same table.

### Notes

- Found live while verifying the fix: deliberately posting a report with `disks`/`ramModules` set to a string instead of an array reproduced the exact failure mode the audit described, and also surfaced two more, previously unknown throw sites sharing the same root cause - `getStorageTypeBreakdown` (Dashboard's storage chart) and `getDiskGroups` (Hardware page) both iterate `client.disks` the same unguarded way. Both are now caught by the `renderSafely` net around `render()`'s own call sequence (section-level isolation, not row-level, since neither is part of the Clients table) - not a hand-audit of all ~7.5k lines, which remains out of scope; see `docs/backlog.md` for what a fuller audit would still need to cover.
- Verified against a real scratch server: two deliberately malformed reports (`disks`/`ramModules` as strings) sat alongside two well-formed ones; the two bad rows showed the fallback message, the two good rows and every other dashboard section (tiles, Hardware, Software) rendered normally, and the real stack traces landed in the console exactly as a real admin would see them.
- No server-side or client-agent change - dashboard-only. Version bump is patch-only per this project's own standing rule.

## [1.0.3] - Authenticode verification for downloaded KB files, a report-filename collision warning, and the rest of the audit's Minor findings resolved

### Added

- **Individual KB `.exe`/`.msu` downloads now require a valid, chain-trusted Authenticode signature before being written to the software repository.** HTTPS plus the host allowlist already bounded *where* a download could come from; nothing previously checked *what* it actually was. `PerformWsusKbDownloadCore` gained a signature-verification step (`VerifyAuthenticodeSignature`, a native `WinVerifyTrust` P/Invoke call - not the weaker, spoofable `X509Certificate.CreateFromSignedFile`) between the size-plausibility check and the write; a new `invalidSignature` result category covers a rejection, and nothing is ever written to disk for a file that fails it. This is the remaining half of an already-partially-accepted WSUS content-verification gap - `wsusscn2.cab` itself stays an accepted limitation (no stable reference hash exists for a continuously-updated live feed), but that reasoning never covered an individual KB file, which has fixed, versioned content. See `docs/threat-model.md` for the full write-up, including the live, empirical verification against a real signed Microsoft installer and a tampered copy of it - not just a self-test.
- **`ReceiveInventory` now warns when two different computer names collide onto the same stored report file.** `SanitizeFileName` collapses every character outside `[A-Za-z0-9-_.]` to a single `_`, so names like `"PC/01"`, `"PC:01"`, and `"PC 01"` all sanitize to the identical filename - one machine's inventory used to silently overwrite another's with no admin visibility. Changing the sanitization scheme itself would orphan every already-stored report under a real deployment, so instead: a genuine mismatch between the incoming `computerName` and whichever one is already in the file about to be overwritten now logs a loud EventLog + debug-log warning. Fail-open (still accepts and overwrites) - refusing a legitimate report would be worse than a visible warning an admin can act on by renaming one of the colliding machines.

### Fixed

- One `DebugLogger.Log` call site (the WSUS missing-KB download-URL rejection) logged a raw, unsanitized `computerName` - every other call site in this file already wraps it in `SanitizeForLog`. Fixed to match.

### Notes

- Closes the rest of the 2026-10-13 external security audit's findings: M2's remaining half (Authenticode, above) and three of the six originally-listed Minor items, re-investigated after initially being triaged as too garbled to act on - two were fully legible after all (the filename collision and the missing `SanitizeForLog` call, both above) and two more were investigated and found to be either already-correct-by-design (license key source path validation - the server's own existing comment already explains why admin-configured catalog paths aren't further restricted, consistent with how this project treats admin config everywhere else) or an already-documented, project-wide, deliberate trade-off (the admin password's DPAPI-reversible storage - `docs/threat-model.md` already states this explicitly for `AdPassword`/`WebPassword`/`Token` together, and a proper fix would be a large, invasive refactor touching roughly 50 unrelated self-tests that all rely on `options.WebPassword` holding live plaintext in memory - not undertaken as a same-session add-on). See `docs/backlog.md` for the full reasoning on each. One Minor item ("any token can write data somewhere") remains genuinely illegible from the original paste - still open, needs a re-paste of the full original text to act on.
- Server self-tests: 543 -> 548 (5 new: 2 for the signature check including one that exercises the real `WinVerifyTrust` P/Invoke call directly rather than an injected fake, 2 for the filename-collision warning, 1 confirming the underlying `SanitizeFileName` collision itself). No client-side change this round.
- Version: patch-only per this project's own standing rule (every future bump increments only the patch digit, regardless of change size) - 1.0.2 -> 1.0.3.

## [1.0.2] / [Windows client 0.18.1] - Raised the bar on the H1 finding: content-integrity verification, opt-in AD-gated enrollment, and a credential-free download path for upgraded clients - see Notes for what a default-config deployment still does not close

### Added

- **Content-integrity verification for software-distribution jobs.** Every catalog entry (`windowsUpdate`/`thirdPartySoftware`, manually created, admin-edited, or auto-detected from the share) now carries a `contentSha256` - computed once, at the moment an admin saves the entry or the server auto-detects/re-downloads the file, never recomputed on every job poll. The hash rides along in every job assignment (`AppendJobIfTargeted`), and the Windows client now verifies the downloaded file against it before ever running anything - a mismatch fails the job cleanly ("downloaded file content does not match the server's expected hash - refusing to run it") with nothing executed. An entry saved before this feature, or whose file wasn't reachable at save time, degrades gracefully (no hash, no check) rather than blocking the save - a stated, accepted trade-off, now closed automatically for pre-existing entries by the backfill below.
- **`ScanSoftwareRepository` now backfills a missing `contentSha256` for every pre-existing catalog entry, with no admin action required.** On upgrade to this version, every catalog entry that existed before the content-integrity feature shipped has `contentSha256 = ""` - there was never a migration step, so verification was a silent no-op for the entire existing catalog until an admin happened to resave each entry by hand. The periodic (and manually-triggered) repository scan now fills in any entry's hash that is currently empty, computed from the real file via the same `ComputeCatalogEntryContentSha256` a manual save already uses, and persists it only if at least one entry actually changed. It only ever fills in a *missing* hash - an already-present one is never recomputed or re-pinned, even if the backing file was later overwritten in place outside this app's own save/upload flow; that case is meant to fail verification, not get silently re-pinned. This closes the "existing entries have no hash" gap on the very next scan after upgrade.
- **`POST /api/v1/client/enroll` now rejects a fabricated `computerName` when AD sync is enabled.** Previously, any authenticated domain user who read the GPO `EnrollmentToken` from SYSVOL could self-enroll under a made-up machine name and receive a real, valid per-machine ingestion token - no device or client compromise needed. The server now checks the enrolling `computerName` against a real AD computer object (reusing the existing `AdLookupService.LookupComputerDescription`, the same lookup AD description sync already uses) and rejects enrollment when no matching object exists. Fails open on an AD lookup error (unreachable, timeout) rather than blocking legitimate enrollment during a transient outage - only a definitive "not found" blocks it. **This gate only runs when an admin has turned `AdSyncEnabled` on, which defaults off** - on a default deployment, fabricated-name enrollment is unaffected by this change. No effect either on any deployment path using the real shared `-Token` instead of `-EnrollmentToken` (WinRM push, local install, or a GPO package built with `-Token`) - those never call this endpoint at all.
- **`GET /api/v1/client/software-download` gives upgraded clients a way to stop needing the plaintext share credential.** `GET /api/v1/client/software-repository-connection` used to hand the software-distribution share's path, username, and password in plaintext to any caller holding a valid token - including a self-enrolled one. The Windows client now downloads installer files directly from the server over the same authenticated channel it already uses for everything else; the server reads the file itself (its own existing write-capable identity) and streams the bytes back. An upgraded, well-behaved client no longer needs or receives the share credential. **The old endpoint stays fully live and unchanged, and keeps disclosing the credential to any token holder that simply calls it instead** - including one that hasn't upgraded, or one that never intends to. This round changes what an upgraded CLIENT does; it does not itself revoke or restrict the credential's accessibility. Retiring the legacy endpoint entirely is tracked as its own backlog item (see `docs/backlog.md`), and rotating the credential post-upgrade is a recommended admin action, also tracked there.

### Fixed

- **`PerformWsusKbDownload`'s automatic KB re-download used to leave a stale `contentSha256` behind** - it updated a catalog entry's `relativePath` directly, bypassing the normal save path (and its hash recompute) entirely. A WSUS-triggered re-download of an already-catalogued KB would silently pin the hash to whatever content existed before, so every subsequent legitimate client download of that entry would fail content-integrity verification against content that no longer matched. Not a security regression (fails closed - rejects legitimate content, doesn't admit tampered content) but would have made hash-pinning actively break a mainstream path. Fixed by re-pinning the hash on every successful re-download.
- **The Windows client's new download-and-verify path initially buffered the entire installer file in memory** before writing it to disk and hashing it - a real `OutOfMemoryException` risk for Windows cumulative-update `.msu`/`.cab` files, routinely 0.5-1.5 GB, found during this round's own code review before it shipped. Replaced with a true streaming download: the response is read in fixed-size chunks, each chunk written directly to the destination file and fed into an incrementally-updated SHA256 hash, so memory use is bounded by the chunk size regardless of file size.
- **`SendSoftwareDownload` (the server side of the same download, see above) had the identical whole-file-in-memory risk on the other end of the pipe** - it called `File.ReadAllBytes` then sent the result in one write, found in the final whole-branch review after this round had otherwise already shipped. Replaced with a streaming response (`SendFileStream`), copied in the same fixed-size chunks `DownloadBytesFromUrl` already uses elsewhere in this file, opened and fully read from inside the same impersonation boundary (`WithSoftwareRepositoryIdentity`) the original buffered read used. The same review also found that this endpoint never re-checked path confinement on read (only `IsValidCatalogRelativePath` at catalog-save time did) - a legacy or hand-edited `relativePath` could bypass it - and that its 500 response leaked raw filesystem exception detail. Both fixed in the same pass: the save-time confinement check is now re-applied on every read before the file is opened (404 if it fails, or if `SoftwareRepositoryPath` itself is unconfigured), and the 500 response now carries a generic message, with the real detail logged server-side only.

### Notes

- Found via an external security review the user pasted into this session (see `docs/backlog.md`'s "External security audit" entry); every claim was independently verified against the real code before any design work began, including a full brainstorm of how to close it properly rather than a quick patch. See `docs/superpowers/specs/2026-10-13-software-distribution-trust-hardening-design.md` for the full design.
- **What a default-config upgrade actually buys you, stated plainly**: with `AdSyncEnabled` off (the default), the enrollment gate provides no protection, and the legacy `software-repository-connection` endpoint keeps disclosing the write-capable share credential to anyone holding a valid token, enrolled or not. The real-world protection this round adds depends on an admin additionally enabling AD sync and, ideally, rotating the software-repository credential - see `docs/threat-model.md`'s `EnrollmentToken` entry and `docs/backlog.md`'s "External security audit" section for the explicit, unflinching version of this. This entry's own earlier framing ("closed the H1 finding") overstated this; corrected here during the final whole-branch review, before the next version bump.
- **Residual risk, not closed by this round, documented in `docs/threat-model.md`**: the AD gate only confirms some computer object exists with the enrolling name - it does not verify the caller IS that machine. An attacker holding `EnrollmentToken` can still enroll under a **real, existing** computer's name, rotating (and thereby revoking) that machine's actual token - both a denial-of-service and an impersonation vector, distinct from the fabricated-name case this round closes when `AdSyncEnabled` is on (off by default - see the Notes below for what that means on a default-config upgrade). Also: each AD-sync-enabled enrollment can block a request thread up to 15 seconds on an AD timeout (existing `AdLookupService` behavior, not new). Both flagged by this round's own review process, tracked for a future round.
- Server self-tests: 522 -> 536 (14 new, across Tasks 1-5 plus two supplemental fixes found during review) -> 542 (6 more, from the final whole-branch review's fixes above: streaming the server-side download, its path-confinement re-check and generic error message, and the contentSha256 backfill). Client self-tests: 86 (net35/net40 each, unchanged baseline) -> 83 (net35/net40 each) after the full download-mechanism rewrite - 4 new (`ToSoftwareDownloadUrl`, two `RunOneJob` cases, `StreamToFileAndComputeSha256`) net of removing `ValidateJobRelativePath`'s 7 tests (now dead - path confinement moved server-side with the new download endpoint); unchanged at 83/83 after this review round (client code itself did not change beyond a test-comment correction). PowerShell/Pester: unchanged at 222/222 - no `.ps1` scripts touched this round.
- Verified against the real build throughout, not just self-tests: every task's diff was independently reviewed (two by Opus, given the security-critical fail-open/fail-closed logic in Task 4 and the scale of Task 6's rewrite), with two review-driven fixes applied and re-verified before this entry was first written, plus the final whole-branch review's own fixes above, re-verified the same way (542/542 server, 83/83 client on both targets).

## [1.0.1] - Fixed an SSRF redirect bypass, a path-traversal input, and an unescaped XSS field, found by an external security review

### Fixed

- **`DownloadBytesFromUrl`'s WSUS download path followed HTTP redirects, bypassing `IsAllowedWsusDownloadUrl`'s host allowlist** (the 0.92.2 SSRF fix) - the allowlist only validated the original URL, never each redirect hop, so a response from an allowed host issuing a 3xx could transparently redirect the fetch to any other host, including an internal/private address. Fixed by disabling `AllowAutoRedirect` and explicitly rejecting any 3xx response instead of following it.
- **`BuildKbDownloadFileName` never validated `kbId`'s character content before concatenating it into a relative file path** - a `kbId` containing `..\` could in principle escape the intended `windows-updates\` subdirectory. Not reachable via automatic KB detection (`ExtractKbFromFilename` already regex-constrains a detected kbId to digits), only via a manually-typed catalog entry field - fixed as defense in depth regardless: `PerformWsusKbDownloadCore` now rejects any kbId that isn't digits-only (after an optional `KB` prefix) before any network call or file write.
- **`app.js`'s RAM module-count label interpolated a client-reported field (`c.ramModules.length`) without escaping it**, the one unescaped value in an otherwise-consistently-escaped template - a malicious or compromised client could report a non-array `ramModules` value whose own `.length` property injected HTML into every admin's dashboard. CSP already blocks script execution, so this was content/HTML injection rather than full XSS. Fixed by wrapping it in the same `escapeHtml()` every other value in the function already uses.

### Notes

- Found via an external security audit the user pasted into this session; every claim was independently verified against the actual code (not taken at face value) before fixing anything. See `docs/backlog.md`'s "External security audit" entry and `docs/threat-model.md`'s "Main Risks" section for the full write-up, including several findings confirmed as real but already-known/documented, and several needing more design work before they can be fixed (connection-count limiting, Event Log flood throttling, a read-only software-repository account, per-job sha256 verification) - tracked there, not fixed in this round.
- Server self-tests: 521 -> 522 (1 new, covering the kbId path-traversal rejection). Full suite re-verified against the real build: 522/522 self-tests, 222/222 Pester, and the XSS fix live-verified via Playwright on a scratch server (seeded a real `ramModules` array, confirmed correct rendering with no regression).

## [1.0.0] - First stable release: WinRM deployment closes the last self-update gap

### Added

- **`Install-ClientWinRM.ps1` gained `-RequireHttpsSelfUpdate`, `-AllowHttpSelfUpdateFallback`, and `-RequireSignedSelfUpdate`** - the three self-update security flags shipped in 0.95.0 for the local-install (`Install-Client.ps1`) and GPO (`Deploy-ClientGpo.ps1`) deployment paths had no equivalent here, a real gap found while answering an unrelated question about where to configure them: a fleet deployed over WinRM had no way to turn these on without a manual follow-up edit on every target. `Install-ClientWinRM.ps1`'s remote deployment runs by copying and remotely invoking `Deploy-ClientGpo.ps1` on each target over WinRM (`$script:RemoteDeployScriptBlock`, self-contained since it executes in a separate `Invoke-Command` runspace); the three new switches are forwarded straight through to that remote invocation, each only appended when set, matching the existing `-Force` pattern. `Install-Wizard.ps1`'s WinRM deployment flow (option 3) now asks the same three questions the local-install flow already asks, instead of requiring an admin to know to pass them by hand.

### Notes

- No client or server binary change - this is a PowerShell-only wiring fix. The self-update flags themselves were already fully implemented client-side in 0.95.0; this closes the one remaining deployment path that couldn't reach them.
- PowerShell tests: added 3 new cases to `tests/Install-ClientWinRM.Tests.ps1` covering all-off, all-on, and default-omitted behavior for the three switches, following the existing `function:powershell.exe` interception pattern. Full suite verified under real Windows PowerShell 5.1 (not pwsh - see repo convention): 49/49 passing across `Install-ClientWinRM.Tests.ps1` and `Install-Wizard.Tests.ps1`.
- **Version**: declared the project's first `1.0.0` milestone here - all three deployment paths (local, GPO, WinRM) now consistently support the same self-update security posture, and the two full-codebase security review passes from the 0.9x series are closed. Going forward, version numbers increment the patch component only (`x.x.n+1`); minor/major are no longer bumped automatically for feature size.

## [0.96.0] - Licenses > Catalog shows live detection automatically, no manual re-click needed

### Added

- **`GET /api/v1/licenses` now includes `detectedComputers` per record** - the live set of machines currently reporting a client-side activation entry matching that record's own `name`/`license` (same case-insensitive, trimmed convention the dashboard's own "Add to licenses" matching already uses). New "Detected" column in Licenses > Catalog, same expand/collapse pattern as the existing "Computers" column. Purely computed, never persisted and never accepted on `POST`/`PUT` - the existing, admin-owned `computers` field is untouched by this: nothing is silently added to or removed from it, a machine that stops reporting the key just stops appearing in `detectedComputers` on the next load. Closes a backlog item raised directly by the user: previously, a brand-new machine reporting an already-catalogued key was invisible anywhere in Licenses > Catalog until an admin noticed and manually re-clicked "Add to licenses" from the Keys page.

### Notes

- Design: of the two options identified when this was first raised, went with a separate always-live field rather than recomputing/persisting `computers` itself - confirmed directly with the user before implementing, since it resolved two further open questions (silent-auto-add vs. confirm-first, auto-prune vs. never-prune) as a side effect by construction, with no write path to the stored field at all.
- Server self-tests: 519 -> 521 (2 new, plus the previous entry's +1 already folded in).
- **Live-verified via Playwright**: created a license record, wrote a matching fake client report, confirmed the new column showed the right live count, the expanded list showed the right machine name, and the static `computers` column stayed at 0 throughout.

## [0.95.1] - Per-machine token lookup is no longer an unbounded linear scan

### Fixed

- **`IsPerMachineTokenValid` used to scan and DPAPI-decrypt every stored per-machine token record on every single request from an enrolled client** (the shared-token check always fails first for those, so this fallback path runs on every one of their requests) - an attacker holding `EnrollmentToken` (the SYSVOL-readable bootstrap secret the 0.95.0 enrollment feature already assumes can leak) could enroll a large number of fake `computerName`s, after which every real per-machine-token request paid a full-list decrypt cost, serialized under one lock - a realistic resource-exhaustion path. Found during 0.95.0's own independent security review, deliberately not rushed into that same release since the feature's more serious findings needed to land first. Fixed with a lazily-built, invalidated-on-every-enroll-or-revoke in-memory index (`clientTokenIndex`) mapping each stored token's plaintext value to its `computerName` - a lookup is now one dictionary probe, and the decrypt cost is paid once per actual change instead of once per request.

### Notes

- Server self-tests: 518 -> 519 (1 new, covering multiple enrolled machines built into the index at once and confirming a revoke only invalidates that one machine's own token). No client-side change.
- Deliberately did not also add an enrollment-count cap (the backlog entry's other proposed option) - the index already closes the concrete per-request cost; an unbounded-storage-growth concern on its own didn't justify the extra admin-facing setting a cap would need. See `docs/backlog.md`.

## [0.95.0] / [Windows client 0.18.0] - Closed 2 backlog security findings: self-update HTTPS now self-heals, GPO deployment no longer embeds the shared token

### Added

- **Self-update HTTPS enforcement is now dynamic and admin-configurable, not a one-time check against install-time `ServerUrl`** - a Windows client deployed over `http://` before the server had a certificate used to be permanently stuck refusing (or never enforcing) HTTPS for self-update, with no way to pick up encryption later short of reinstalling. The server's inventory ack now advertises an `httpsPort` whenever HTTPS is enabled **and the listener has actually bound** (`BuildWindowsClientUpdateInfo` checks the real listener state, not just the `UseHttps` config flag - a bind failure, e.g. no certificate configured yet, used to advertise a port nothing was listening on, sending every opportunistic attempt into a guaranteed failure instead of correctly omitting the field), and the client re-evaluates fresh on every self-update attempt (`ApplySelfUpdateFromServerCore`): if `ServerUrl` is `http://` but `httpsPort` is advertised, it opportunistically retries over `https://` on that port instead. A new client flag, `--allow-http-self-update-fallback` (`-AllowHttpSelfUpdateFallback` in `Install-Client.ps1`/`Deploy-ClientGpo.ps1`/`Install-Wizard.ps1`), controls what happens when no HTTPS option is available right now (or the opportunistic attempt itself fails - this client never overrides .NET's default certificate validation, so that's a real TLS rejection, not a formality): unset keeps today's strict "require" meaning; set, it falls back to plain `http://`, matching how self-update already behaves with neither flag set - useful for a deployment that may never get a certificate. Whether a client enforces or falls back remains entirely client-side and install-time, same as before - never something the server's own response can turn off. `Install-Wizard.ps1` now asks about all three self-update flags (`RequireHttpsSelfUpdate`, `AllowHttpSelfUpdateFallback`, `RequireSignedSelfUpdate`) directly instead of requiring an admin to already know to pass them to `Install-Client.ps1` by hand. See `docs/self-update-signing.md`. Linux client parity (`linux-client/selfupdate.go`) remains a known, separate gap.
- **GPO-deployed clients no longer need the real shared ingestion token embedded in `Install-ClientGpo.cmd`** - that file is distributed via SYSVOL (or an equivalent GPO startup-script share), readable by every authenticated domain user for as long as the package stays rolled out. A new, narrowly-scoped `EnrollmentToken` (server setting; `-EnrollmentToken` on `New-ClientGpoPackage.ps1`/`Deploy-ClientGpo.ps1`/`Install-Client.ps1`/`Install-Server.ps1`, and a "Use Enrollment Token" checkbox on the dashboard's own Agent Actions > Update Package generator) replaces `-Token` for this one path: a client started with only this bootstrap secret calls the new `POST /api/v1/client/enroll` once, on first contact, and gets back its own real, unique per-machine ingestion token (`EnrollClient`). Re-enrolling an already-enrolled `computerName` **rotates to a brand-new token**, invalidating the old one, rather than returning the existing value unchanged - a client that loses its token (revoked, or rotated away by someone else's re-enrollment) notices via a `401` on its next report and re-enrolls automatically on the next cycle (`ShouldClearTokenForReenrollment`/`CollectAndSave`), so this is self-healing, not a standing outage. The client persists the learned token the same way a server-pushed rotation already is (the service's own registry Environment value, never the command line) and never presents `EnrollmentToken` again afterward. New admin-facing surface: Settings > Server > Enrollment Token (view configured-state, regenerate) and a per-machine token table with per-row Revoke (`GET`/`DELETE /api/v1/client-tokens`). `-Token` still works unchanged for any deployment not adopting this pattern. Honestly scoped, not a perfect fix: an attacker who reads the GPO `.cmd` after rollout could still enroll under a brand-new `computerName` of their own choosing and obtain a real (if visible and revocable) token that way - narrower than today's complete shared-token exposure, not eliminated. See `docs/threat-model.md`.

### Fixed (found by two independent review passes before this shipped)

A real bug found in a self-test is the one worth flagging loudest: `TryEnrollIfNeededCore`'s first version only injected the network call, not the token-apply step, so its own enrollment-success self-test called the REAL `ApplyLearnedIngestionToken` - which writes to the actual `HKLM\SYSTEM\...\Services\WindowsInventoryLiteClient` registry key. Running `--self-test` elevated on a machine with the real client service installed would have silently overwritten its production ingestion token. Fixed by injecting the apply step too, the same way the network call already was. Caught during review, never shipped.

Everything else, grouped by what it protects:

- **A client authenticated with its own per-machine token could be silently handed the real shared `Token` in its next inventory ack**, permanently overwriting its per-machine token with the shared one and defeating the whole feature. Root cause: `AuthenticatedWithPreviousToken` inferred "used the previous shared token" from "didn't match the current one" - true only while `IsIngestionTokenRejected` had exactly two accept paths; `IsClientTokenRejected` added a third (a per-machine token) without updating this inference. Fixed by checking the actual `PreviousToken` value directly instead of inferring by exclusion.
- **Re-enrolling an already-enrolled `computerName` used to return the existing token unchanged** - anyone holding `EnrollmentToken` (the exact SYSVOL exposure this feature exists to close) could silently obtain an already-active machine's real, live token just by knowing its name, invisible to the admin (no new row, the existing row never changed). Now rotates instead (see Added above) - theft-by-name becomes loud, detectable disruption rather than a silent copy.
- **`Install-Server.ps1`'s turnkey GPO-package path, and the dashboard's own separate C# `.cmd` generator (`ConfigureClientPackage`/`GenerateCmdLines`, used by Agent Actions > Update Package), both still embedded the real shared `Token` even when `EnrollmentToken` was in use** - and a client that starts with a real `Token` never calls the enroll endpoint at all, so `EnrollmentToken` was silently inert through either path. `Install-Server.ps1` now omits `-Token` from the generated package whenever `-EnrollmentToken` is supplied; `New-ClientGpoPackage.ps1` warns loudly if both are passed together directly. The dashboard generator gained real `EnrollmentToken` support (a `useEnrollmentToken` request field, `-EnrollmentToken` line generation/parsing, and the new checkbox) instead of having none at all.
- **`DELETE /api/v1/client-tokens/{computerName}` decoded the computerName twice** - `ExtractIdFromPath` already URL-decodes once; a second `Uri.UnescapeDataString` call on a computerName containing a literal `%` (enrollment only validates length, not character set) could revoke a *different* machine's token than the one requested, or make a name with the right characters unrevokable at all. Now decodes once.
- **`Deploy-ClientGpo.ps1`'s full-reinstall path (any version mismatch - every package upgrade, or a client that has since self-updated past the package version) deleted and recreated the whole service registry key, wiping a learned per-machine token** that the earlier "already current" fix (this same round) only protected on a no-op redeploy. Both paths now share one pure, tested decision (`Resolve-TokenForRedeploy`): an explicit `-Token` always wins, otherwise whatever is currently stored is read back and preserved before the delete.
- `EnrollClient` encrypting a newly-issued token now sets the existing `encryptionAtRestDegraded` flag on failure, matching every other secret-storing call site - it used to ignore that outcome, so a DPAPI failure here would store a token in plaintext with no dashboard warning.
- Dashboard: saving the Update Package form didn't refresh the "Use Enrollment Token" checkbox or its explanatory text from the save response, only the one-line status summary - caught live while verifying the fix above, not by either review pass.

### Notes

- Both backlog findings were deliberately deferred during the 0.92.2 review at the user's own request ("только в беклог"), then picked up and closed together in this round after a real design discussion for each: self-update went from "pick one of two options" to "support both, admin-selectable" once the user pointed out a cert-less test environment must keep working; the GPO token went through three explicit design variants (rejected: a single-use enrollment with no real per-machine identity; rejected: a HOTP/TOTP-style client-generated token from a hardcoded key - fatally flawed, since `Build-Client.ps1` produces one generic binary for the whole fleet, so any embedded secret is extractable from any endpoint running it) before landing on the per-machine-token design shipped here - which two independent review passes (security-focused and code-quality-focused, fresh context, no shared history with the implementation) then found real gaps in before it shipped, listed above.
- Server self-tests: 501 -> 518 (17 new). Client self-tests: 71 -> 86 (15 new, both net35 and net40 builds, identical) - includes a `ToHttpsServerUrl` fix for a real `UriBuilder` leniency bug found while writing this round's own tests (`new UriBuilder("not-a-url")` doesn't throw - it silently treats the input as a bare hostname; fixed with an explicit `Uri.IsWellFormedUriString` pre-check). PowerShell: full suite 199 -> 214 (15 new), 0 failed.
- **Live-verified via Playwright**, twice (once before the review passes, once after, to confirm the fixes): Settings > Server > Enrollment Token block spacing against its neighbors; regenerate -> enroll a test client via `curl` -> appears in the table -> Revoke -> old token gets `401` -> re-enroll mints a genuinely different token (confirming the rotate fix); Agent Actions > Update Package's new checkbox, confirming the generated `.cmd` embeds only `-EnrollmentToken`, never `-Token`, and that the hint text updates correctly after Save (the dashboard bug fixed above).
- **Versioning note**: this project still tracks the Windows client's own version independently of the server/dashboard version (see the note at the top of this file) - both bumped together this round because both gained real new behavior, not because they are being unified under one number. `Install-Server.ps1`/`Install-Client.ps1`/`New-ClientGpoPackage.ps1`/`Deploy-ClientGpo.ps1` themselves have no version-reporting surface and track the repo's own git history instead.

## [0.94.0] / [Windows client 0.17.0] - Closed the remaining 4 findings from the 0.92.2 review: argument validation, settings atomicity, licenses ACL ordering, HTTP/HTTPS warning

### Added

- **Windows client rejects a software-install job whose server-supplied `arguments` contains that installer's own package/image-selection switch** (`TryFindDangerousInstallerArgument`, `RunOneJob`) - a compromised server could previously smuggle an extra `msiexec /i`, `dism /packagepath:`, etc. into an admin-configured catalog entry's arguments field to redirect the install at a different file than the one `relativePath` already resolved and the software-repository confinement already validated (dism in particular genuinely accepts multiple `/packagepath:` values in one `/add-package` call). Scoped to each installer's own real, documented switches - verified against their actual command-line syntax, not guessed - so legitimate admin-configured content (`PROPERTY=value` pairs, `/quiet`, `/norestart`, `/passive`, `/forcerestart`, `/log:path`) is never touched; direct execution of a plain `.exe` has no such switch convention to smuggle and is untouched entirely.
- **Settings > Server's "Connection status" card now warns when HTTP and HTTPS are both reachable at once** - previously two independent status dots gave no indication that the dashboard and its credentials remain servable unencrypted on the HTTP port after HTTPS is turned on. Worded to match the project's own documented guidance: leaving HTTP on as a recovery path is supported and can be deliberate, so this is informational, not a nag to disable it immediately.

### Fixed

- **`ConfigureServerSettings` could partially apply a settings request** - a field validated and applied early (`options.X` mutated in memory) while a later field in the same request failed validation left the earlier change live in the running process with nothing persisted to `config.json`, reverting silently only on the next restart. Every field's validation now still runs in the exact same order/position as before (so which error wins when multiple fields are invalid in one request is unchanged), but the actual mutation is queued and only applied once the entire request - including the HTTP/HTTPS bind attempts, physically relocated to run last since they're the one thing that can only discover failure by actually trying it - has fully succeeded. The whole apply-and-persist sequence is now wrapped in `configFileLock` too, so two concurrent settings saves (two admin tabs, a double-submit) can no longer interleave their mutations.
- **`SaveLicenses` wrote `licenses.json`'s real content before restricting its ACL**, unlike `SaveServerConfigValues`/`SaveLinuxKnownHosts`, which already restrict a temp file's ACL before writing anything into it. Brought in line with that same pattern: now ACL-restricts a blank temp file first, writes content, atomically replaces the real path, then reapplies the ACL as a backstop.

### Notes

- Server self-tests: 500 -> 501. Client self-tests: 63 -> 71 (both net35 and net40 builds, identical).
- `ConfigureServerSettings`'s rewrite is covered by a new regression test sending one valid field alongside one invalid field in the same request and confirming the valid field was never applied - the exact failure mode this closes.
- **Not live-verified in a browser this round** (Settings > Server's new warning specifically) - the Playwright MCP connection was unavailable in this session. Syntax-checked and logic-reviewed only; please confirm in a real browser when convenient: enable both HTTP and HTTPS, confirm the warning appears in Connection status with the correct port, confirm it disappears when HTTP is turned off.
- Bumps server/dashboard version to 0.94.0 and Windows client version to 0.17.0 (the client gained real new behavior - rejecting dangerous installer arguments - so per this file's own versioning note it bumps too, unlike a server-only fix).

## [0.93.2] - Clients/Software pagination could collapse to a single page after expanding a row and scrolling

### Fixed

- **User-reported**: expanding a client's (or software's) row details and scrolling down to read them, then staying on the page long enough for a poll tick (or a window resize) to re-measure the viewport-adaptive page size, could make every client/software row render on one single page instead of staying split across several. Root cause: `computeLiveRowsPerPage` measures available space as `window.innerHeight - tbody.getBoundingClientRect().top - PAGER_RESERVE_PX` - `getBoundingClientRect().top` is viewport-relative and goes negative once the page is scrolled past the table, and nothing clamped it, so the computed "available space" (and therefore the page size) could balloon to several times its normal value the moment that happened. `state.expandedDetails` already preserves a row's expanded state across a re-render, so staying scrolled down to read expanded details while fleet data changes elsewhere (a routine 30s poll pulling in a new client report) was enough to trigger it, with no special action needed beyond expanding a row and scrolling. Fixed by clamping the measured `top` to a minimum of 0 before computing available space - confirmed via a direct arithmetic replay of the formula (top=-1500 against a 900px viewport: page size before the fix inflates from a normal ~14 to ~58; clamped, it stays bounded at ~21).

### Notes

- Single shared function (`computeLiveRowsPerPage`), used by both the Clients and Software tables' adaptive pagination - one fix closes it for both.
- **Not live-verified in a browser this round** - the Playwright MCP connection was unavailable in this session. Verified instead by fully tracing the call path (poll tick -> `render()` -> `recalculateActivePagination()` -> `computeLiveRowsPerPage`) and replaying the exact formula with realistic before/after numbers. Please confirm in a real browser when convenient: expand a row, scroll down past the table, wait for the next poll tick (or trigger one by resizing the window) and confirm pagination stays correct.
- Bumps server/dashboard version to 0.93.2 (dashboard-only change; client unaffected, no version change).

## [0.93.1] - Closed 3 test-coverage gaps from the 0.92.2 review: certificate path, RunOneJob confinement/dispatch, build/sign scripts

### Added

- **26 new server self-tests** covering the certificate import/risk-evaluation path (`EvaluateCertificateRisks`, `ParseCertificateUpload`, `ImportCertificateIntoStore`, `StoreUploadedCertificate`, `ConfigureCertificate`, `DeleteConfiguredCertificate`, `BuildCertificateStatusPayload`) - previously zero coverage on an otherwise well-tested security surface. Scoped to what's safe to exercise without elevation: the pre-store-access failure paths and the store LOOKUP paths (read-only), never the actual install/remove-from-`LocalMachine\My` success paths, which would mutate the real certificate store of whatever machine runs `--self-test`.
- **12 new Windows client self-tests** covering `RunOneJob`'s `relativePath` subfolder-confinement logic and its `.msi`/`.msu`/`.cab`/default installer-format dispatch - both pulled out into their own pure, directly-testable functions (`ValidateJobRelativePath`, `ResolveInstallerLaunch`, both on `InventoryCollector`) so they can be exercised without a real software-repository share and without actually launching `msiexec.exe`/`wusa.exe`/`dism.exe` as a side effect of a self-test. Pure extraction, no behavior change - `RunOneJob` calls the same logic it always did.
- **3 new Pester test files** (`tests/Sign-ClientRelease.Tests.ps1`, `tests/Build-Client.Tests.ps1`, `tests/Build-Server.Tests.ps1`) - the last 3 reviewed scripts with no matching test file. `Sign-ClientRelease.Tests.ps1` covers all of its real behavior deterministically (missing binary/key, public-only key rejection, a produced signature that verifies against the matching public key and fails against a tampered binary, UTF8-without-BOM output). `Build-Client.Tests.ps1`/`Build-Server.Tests.ps1` each run a real compile (skipped gracefully if the relevant .NET Framework compiler isn't present) and confirm the produced executable actually passes its own `--self-test` - not just that a file got created.

### Notes

- Server self-tests: 473 -> 499. Client self-tests: 51 -> 63 (both net35 and net40 builds, identical). PowerShell: full suite 199/199 passed (9 new), 0 skipped, 0 failed.
- No functional/behavioral change anywhere in this release - test coverage plus two pure, behavior-preserving extractions in the Windows client. Client version is not bumped, per this file's own versioning note: nothing about what the client does changed.
- Bumps server/dashboard version to 0.93.1.

## [0.93.0] - Licenses > Keys: fixed "Add to licenses" hijacking an unrelated record, made Delete whole-group

### Fixed

- **"Add to licenses" matched an existing catalog record by product name alone**, so a product with several genuinely different keys across different machine groups (e.g. several real Windows 10 Pro keys fleet-wide) would open an unrelated existing record for editing instead of creating a new one - the new key and its machine list were silently discarded unless the admin happened to notice the License field already showed the old value. Now matched by product name **and** key (`findLicenseForProductAndKey`): a key that doesn't already have a matching catalog record opens a blank new one; re-clicking "Add to licenses" for a key that already has one now also unions in any newly-reporting machines instead of leaving the record's computer list stale.

### Changed

- **Licenses > Keys' Delete is now a whole-group action**, matching "Add to licenses"'s own scope: one click removes the collected key from every machine reporting it, instead of only the one machine whose inline Delete button was clicked (the only option before this). The per-row machine list is now a plain list (name + source), matching how Inventory > Hardware/Software already present a grouped row's member machines.

### Notes

- Dashboard-only change (`server/dashboard/app.js`); no server/client wire format change. Live-verified end to end against a scratch server: two machines sharing one key plus a third machine with a different key of the same product name each promote to their own separate catalog record; a fourth machine later joining the first key's group gets picked up on a repeat "Add to licenses" click; group Delete removes the key from all three member report files on disk, confirmed by reading them directly, leaving the unrelated key's record untouched.
- Licenses > Catalog's `computers` field is still a static snapshot set when a record is created or re-added, not a live computed view - a brand-new machine reporting an already-catalogued key does not appear in that record until "Add to licenses" is clicked again for that key's group. Making it fully automatic (no click needed) was not implemented in this round - flagged for the user to decide if wanted.
- Bumps server/dashboard version to 0.93.0 (client unaffected, no version change).

## [0.92.3] / [Windows client 0.16.2] - Closed the Minor findings from the 0.92.2 full-codebase review

### Fixed

- `ExpandInstallTarget` could misparse a plain hyphenated hostname made of bare digits on each side (e.g. `"5-10"`) as an IP range, because .NET Framework's legacy `IPAddress.TryParse` also accepts a non-dotted numeric string (`"5"` -> `0.0.0.5`). Now requires at least one dot on the side(s) expected to be a dotted-quad before attempting range parsing, so a target genuinely named like that is passed through unchanged.
- `BuildSharedActivationKeyGroups` (and its matching per-client lookup) now `.Trim()` the decrypted key and product name before building the grouping key, so incidental whitespace in one machine's registry-sourced key text no longer prevents it from grouping with an otherwise-identical key reported by another machine.
- `ExtractKbFromMsuFile`'s `expand.exe` argument string is now built with this project's own `QuoteArgument` helper instead of raw concatenation, matching every other `ProcessStartInfo.Arguments` construction in the file (not currently exploitable - NTFS filenames can't contain `"` - but was the one inconsistent case).
- `Install-Server.ps1`'s HTTPS certificate import no longer requests `X509KeyStorageFlags.Exportable` - the private key only needs to be usable by this machine's own HTTPS binding, never re-exported, so there was no reason to widen who/what could later export it.
- The Windows client's `PostJson`/`HttpGet`/`HttpGetBytes` now assign `ServicePointManager.SecurityProtocol` instead of OR'ing TLS 1.2 into whatever an older OS/.NET default may have already enabled - every HTTPS call this client makes is to this same server, which only ever accepts TLS 1.2 anyway, so there was no reason to leave a legacy SSL3/TLS1.0/1.1 bit enabled alongside it.

### Notes

- Covered by 2 new server self-tests (471 -> 473); client and PowerShell suites unchanged in count, all green (client 51/51, PowerShell 32/32).
- One Minor finding from the 0.92.2 review was deliberately left open, not a quick fix: WSUS cab "verification" is size-plausibility + TLS only, with no independent hash check. `wsusscn2.cab` is a continuously-updated live feed with no fixed released version, so there's no stable, independently trusted reference hash to pin against - the only real protection remains TLS to the hardcoded Microsoft redirect URL. Left in `docs/backlog.md`.
- Bumps server/dashboard version to 0.92.3 and Windows client version to 0.16.2.

## [0.92.2] / [Windows client 0.16.1] - Full-codebase security review: SSRF/RCE chain, plaintext license storage, race condition, and 10 other findings fixed

Full security/logic/comment-accuracy review of the entire codebase (server, client, dashboard, PowerShell deployment scripts - roughly 48,000 lines), split across 6 independent reviewer passes by domain. Every Critical and most Important findings below are fixed in this release; a handful of lower-priority or design-sensitive items are tracked as open backlog entries instead of rushed.

### Fixed - Critical

- **SSRF + fleet-wide RCE via an unvalidated WSUS `downloadUrl`** (independently found by two reviewers). A client's own `wsus-scan-results` report (authenticated only by the one ingestion token every fleet member shares) could plant an arbitrary `downloadUrl` for a missing KB with zero validation. An admin's routine "Download now" click then had the **server itself** fetch that URL (any host, any scheme) and write the response to the software repository - worse, `PerformWsusKbDownload` immediately rewrote the existing catalog entry's `relativePath` to point at the new file, so the very next scheduled "install Windows updates" push would run it, likely elevated, on every targeted machine in the fleet. Fixed with a new `IsAllowedWsusDownloadUrl` allowlist (https-only, host must end in a real Microsoft update-distribution domain), enforced both at ingestion (stripped before the value is ever persisted) and again immediately before the fetch (defense in depth). Also added an explicit upper bound on downloaded bytes (previously unbounded for a chunked response with no `Content-Length`).
- **`DeleteClientLicenseKey` wrote a client's report file with no `reportFileLock`**, the one license-key-mutating endpoint that didn't - every sibling writer of that same file takes this lock around its own read-modify-write. An admin's delete could race a routine inventory check-in for the same machine and lose one side's write.
- **The curated Licenses > Catalog stored a key's `license` field in plaintext**, unlike the auto-detected Licenses > Keys entries (DPAPI-protected since the key-detection feature shipped). `CreateLicense`/`UpdateLicense` now encrypt it the same way; `SendLicenses` decrypts for display (an at-rest control, not a new reveal-on-click step - the UI is unchanged). A legacy plaintext record still reads back correctly (`SecretProtector.Unprotect` passes a non-"dpapi:"-prefixed value through unchanged) and gets encrypted on its next save.

### Fixed - Important

- `ReceiveWsusScanResults` skipped the `computerName` length guard every sibling ingestion endpoint already has, reopening a `PathTooLongException` crash path.
- `excludedComputers` had no IP-address rejection, unlike `targets` - an admin typing an IP there got no error and the exclusion silently never took effect (the *more* dangerous direction: the job still reaches the machine they meant to exclude). Both fields now share one `TryRejectIpAddressTargets` helper so they can't drift apart again.
- SSH-based uninstall (`RunLinuxClientUninstallTarget`) skipped the shell-metacharacter check (`ValidatePosixShellSafe`) its install sibling already applies to the same `installPath` value, before interpolating it into a remote shell command - a narrower, admin-authenticated version of a command-injection class this project has fixed before.
- WinRM/SSH push processes (`ReadProcessStreamsWithoutDeadlock`) had no timeout - a hung remote process (dropped connection, wedged service) blocked the handling ThreadPool worker forever, and since a bulk job processes its targets sequentially on one worker, one hung target silently stopped every later target in that same job from ever being attempted. Now bounded at 15 minutes, killing the process and reporting a timeout result on expiry.
- The Windows client's `licenseKeySources` (learned entirely from the server's own inventory-ack response) had no validation at all - a compromised server could direct every client in the fleet to read and report back any `HKLM`/`HKCU` registry value under cover of ordinary telemetry. Now restricted to the `SOFTWARE` subtree, the only place a real license key source ever legitimately lives.
- `Test-BatchSafeValue` (`Install-Client.ps1`/`Install-Server.ps1`) didn't reject `%`, which `cmd.exe /c` (used by `Invoke-ServiceCreate`) expands inline - `New-ClientGpoPackage.ps1` already escapes this for the same class of field; the install scripts now reject it outright.
- `ChangeAdminPassword`'s `currentPassword` comparison never fed the shared per-IP lockout counter `SendLoginResult`/Basic Auth already use - an attacker holding a hijacked session cookie could guess it unboundedly. Now wired into the same `RecordBasicAuthAttempt` counter, checked globally before any request is dispatched.
- **The CSP's inline-script hash was computed against LF line endings, but this exact checkout (and most Windows checkouts, given `core.autocrlf=true`) served the dashboard files with CRLF** - a real, currently-active mismatch, not just a theoretical risk: confirmed by computing the hash of the as-checked-out file before this fix (didn't match) and after (matches exactly). Symptom: the saved dark/light theme preference silently never restored on reload. Added `.gitattributes` forcing LF for `server/dashboard/*.html`/`*.js`/`*.css` and converted the 3 files' current line endings.
- 3 `querySelector` calls built an attribute selector from a raw, unescaped `computerName` (a fleet-reported field) instead of `CSS.escape()`, unlike sibling lookups in the same handler - a quote in the name would throw an uncaught `SyntaxError`, silently breaking that one action for that one machine.
- `deleteLicenseKey` didn't clear `state.revealedLicenseKeys[computerName]`, a cache keyed by array *position* - after a delete shifted later entries down by one, the next reveal (or "Add to licenses") on a shifted row could show the **wrong product's real key**.

### Notes

- All fixes covered by new self-tests (server: 459 -> 471; client: 50 -> 51; PowerShell: +2 Pester tests) - full suites green throughout, no regressions.
- Deferred to `docs/backlog.md`, by explicit user decision or because they need more design than a quick fix: self-update's signature/HTTPS verification defaulting off with no wizard path to enable it; the GPO-generated `.cmd` embedding the ingestion token in plaintext for SYSVOL distribution; validating the server-supplied `arguments` string `RunOneJob` passes to an installer; `ConfigureServerSettings` partially applying fields in memory on a later validation failure; and several Minor hardening/test-coverage items.
- Bumps server/dashboard version to 0.92.2 and Windows client version to 0.16.1.

## [0.92.1] - Software Catalog: dropped the "Last scanned" status line

### Changed

- **The "Last scanned: ..." status line above the discovered-files table is gone** on both Software Catalog > Windows updates > Catalog and > Third-party software - a successful scan now updates the table silently. A failed scan still reports "Last scan attempt failed: ..." (with the last-successful-scan time folded into that message when available) - only the plain success-case status line was removed.

## [0.92.0] - Licenses > Keys: "Add to licenses" promotes a detected key into the curated Catalog

### Added

- **A new "Add to licenses" button on every Licenses > Keys row** jumps to Licenses > Catalog with the Add form already open and prefilled: product name, the real decrypted key, and every client sharing it. Matched by product name first - a product that already has a Catalog entry opens that EXISTING record for editing (untouched by the prefill) instead of creating a duplicate, same precedent as the Software table's own "License" button. Closes the "Add" half of `docs/backlog.md`'s "Delete/Add actions on the Licenses > Keys table" entry (Delete shipped in 0.90.0).
- The key is decrypted on demand the same way the existing "show" reveal already works - reuses a prior reveal's cached value when present, otherwise fetches it fresh.

### Fixed

- **The Catalog's Name field came up blank whenever the Add/Edit form opened with a name already filled in** (both this new button and the pre-existing Software-table "License" button) - `openLicenseForm`'s own trailing `.focus()` call triggered the Name field's datalist-reopen workaround (`handleDatalistFieldFocus`), which clears the visible value on focus and only restores it on blur. Now only autofocuses Name when it's genuinely empty (a brand-new blank entry) - a latent bug surfaced while testing the new button, pre-dating this release.

### Notes

- Live-verified on a scratch server with 2 synthetic reports sharing one real Windows 10 Pro GVLK: clicked "Add to licenses" with the key not yet revealed, confirmed the form opened with the correct product/key/both computers prefilled, saved, and confirmed the resulting Catalog row.

## [0.91.1] - Settings > Credentials: paired blocks read as one

### Changed

- **"Windows Client update credentials" now reads as one block with "Software repository" right under it, and likewise "Linux Client update credentials" with "SSH key"** - the divider line and gap between the first block of each pair and the one after it is gone, closing the visual seam. Purely cosmetic: each block keeps its own Save button, its own fields, and its own save endpoint exactly as before - nothing about saving credentials changed.

## [Windows client 0.16.0] - Full Office activation key recovery for Volume License/KMS installs

### Added

- **A Volume License/MSI-activated Office install (KMS or MAK) now yields its full 25-character product key**, not just the last-5-character `PartialProductKey` - a real, verified `DigitalProductID` registry value exists for these installs (under `HKLM\SOFTWARE\Microsoft\Office\<version>\Registration\{GUID}`), encoded with the same base24 scheme Windows' own `DigitalProductId` uses. A prior pass of this feature assumed Office 2013+ could never yield a full key at all - re-opened after the user independently reproduced full-key recovery on a real Office 2016 install via a community PowerShell script. Click-to-Run/retail Office (a different, OSPP token-based licensing mechanism) still has no `DigitalProductID` value to find, so it continues to fall back to the partial key exactly as before.

### Fixed

- **The byte offset is NOT the same as Windows'.** The community script (and this feature's own first implementation) assumed Office reused Windows' fixed offset 52 - live-tested against a real Volume License Office 2016 install this session, that produced a plausible-*looking* but WRONG 25-character key (confirmed wrong against the machine's own real `PartialProductKey` and the published GVLK). The real key was found at byte offset 808 of a 1272-byte blob (Windows' own blob is ~164 bytes) via a brute-force scan. Rather than hardcode 808 on one data point, the client now scans every possible offset on each machine and only accepts a decoded key whose last 5 characters match that same product's already-trusted `PartialProductKey` - self-validating per machine regardless of how Office's own blob layout varies by version/build, and incapable of ever surfacing an unverified, wrong-looking-right key.
- Checked against both the native and `Wow6432Node` registry roots (32-bit Office on a 64-bit client process, and vice versa) - this fleet runs both.

### Notes

- Live-verified end to end on this session's own real, Volume License/KMS-activated Office 2016 Standard install: decoded key `JNRGM-WHDWX-FJJG3-K47QV-DRTFM` exactly matches both the machine's own real `PartialProductKey` suffix (`DRTFM`, re-confirmed live via WMI) and the server's own embedded "Office Standard 2016" GVLK table entry - so this also now correctly gets the KMS badge and cross-client grouping already built in 0.90.0/0.91.0.
- 3 new self-tests cover the pure decode-and-validate logic (`DecodeOfficeDigitalProductIdKey`): finding a key at a non-Windows offset, rejecting a real decoded key when the expected suffix doesn't match (the actual safeguard this whole feature exists for), and refusing to scan without a valid 5-character anchor. The registry-tree-walk itself is WMI/registry-dependent glue, verified live rather than unit-tested, same as the rest of this feature.

## [0.91.0] - Licenses > Keys: one row per key, with every client using it listed

### Changed

- **A key shared by several clients (chiefly KMS/GVLK keys) used to produce one near-identical row per client**, with a "+N more" note revealing the rest only on hover. Now collapsed into a single row per distinct key: the Product/KMS badge/Key-reveal stay shared across the group, and a "Clients" column lists every client using that key, each with its own detection source and its own Delete button (deletes only that one client's collected entry, same semantics as before - if still detectable there, it reappears on its next report). A key unique to one client still renders the same way, as a one-member group - no special-casing needed.
- Purely dashboard-side: grouping reuses the `sharedWith` field the server already computed and sent per entry (`BuildSharedActivationKeyGroups`, shipped in 0.90.0) - no server or client-agent change.

### Notes

- Live-verified on a scratch server with 3 synthetic reports (two clients sharing one real Windows 10 Pro GVLK via different detection sources, one client with its own unique key): grouping, the shared reveal, per-client delete (confirmed the dialog names the specific client, and the server-side JSON file lost only that one entry), and column sort all checked via Playwright.

## [Windows client 0.15.1] - Detected Windows activation key now labeled with the real OS version

### Fixed

- **A detected Windows activation key's product label was the generic, edition-only `SoftwareLicensingProduct.Name` string** ("Windows(R), Professional edition") with no OS major version at all for client SKUs, shown as-is in Licenses > Keys. Now uses `Win32_OperatingSystem.Caption` instead - already collected into the report's own `os.caption` field, no new query - which carries both the version (7/8/10/11, or a Server release) and the edition in one string (e.g. "Windows 10 Pro"). Office entries are untouched.

### Notes

- Live-verified on this session's own real Windows 10 Pro host: the Windows activation key entry's product label changed from the generic enum string to the real OS caption.

## [0.90.1] - Dashboard: fix zero-gap Save buttons, pair WinRM/SSH credentials, drop redundant schedule hints

### Fixed

- **A form's Save button sitting flush against the field grid above it, no visible gap** - reported live on Settings > Linux's "Linux client targeting" card, but the same root cause (neither `.pkg-grid` nor `.pkg-buttons` carries a margin on the side facing the other) affected 5 instances project-wide: Settings > Linux's "Linux client targeting" and "Install defaults", and Settings > Windows's "Install defaults", "Windows updates install window", and "Third-party software install window". Fixed with one adjacent-sibling rule (`.pkg-grid + .pkg-buttons`) scoped to exactly this adjacency - left alone the many other places where a `.cert-hint`/`.pkg-status` paragraph already bridges the gap, or where `.pkg-buttons` sits nested inside its own `.pkg-grid` as a grid item and already gets spacing from the grid's own `gap`.

### Changed

- **Operations > Push & Schedule's WinRM credentials and SSH credentials cards now sit side by side** instead of stacked, matching the Windows schedule / Linux schedule / Linux client targeting row below. Given its own wider row (`.updates-credentials-row`) rather than reusing that row directly - its `.credential-manual-grid` needs more width than the 280px columns below support, which is exactly why WinRM used to get pulled out of a shared row entirely (see the standalone-block history this replaces).
- **Removed the "Auto-pushes outdated Windows/Linux clients using the ... credentials above" hint lines** from the Windows schedule and Linux schedule cards - redundant now that both credentials cards sit directly above, visibly in view.

### Notes

- Live-verified on a scratch server via Playwright: all 5 fixed Save-button instances screenshotted before/after; the new WinRM/SSH row checked in both "Global" and "Manual credentials" modes (confirms the wider 2-column credential grid doesn't overflow) and at a narrow 1000px viewport (confirms it still wraps to stacked cleanly); spot-checked Settings > Credentials' nested-grid-item Save buttons to confirm the new CSS rule didn't introduce a double gap there.

## [0.90.0] - Automatic Windows/Office activation key detection, KMS marking, shared-key grouping, and a Delete action on collected license keys

### Added

- **Windows and Office activation keys are now detected automatically**, no admin configuration needed, feeding into the existing Licenses > Keys table alongside the admin-configured "License key sources" entries (same table, same encrypt-at-rest/reveal-on-click mechanism - no new storage).
  - **Windows**: tries, in order, the OEM-firmware-embedded key (`SoftwareLicensingService.OA3xOriginalProductKey`, full key, zero decode risk), then a `DigitalProductId` registry decode (full key, a faithful C# port of the classic base-24 algorithm - includes correctly handling "N"-edition keys and detecting the all-placeholder result a MAK- or digital-license-activated machine produces when no real key was ever entered), then falls back to the last 5 characters (`PartialProductKey`) if neither full-key path yields anything.
  - **Office**: last 5 characters only (`PartialProductKey`), for Office 2013+/365 - the full key is not recoverable for these versions by design, confirmed directly against Microsoft's own documentation rather than assumed. Office 2010 and earlier (where a full-key decode would be possible) is explicitly out of scope - too rare in a real current fleet to justify the extra work.
  - **Live-verified on a real Windows 10 Pro machine this session**: real OEM key, real Office partial key, and - via the registry-decode path, confirmed independently against this machine's actual registry bytes - the real, correctly-N-spliced, published Windows 10 Pro GVLK.
- **KMS marking**: a detected key matching a known Microsoft-published Generic Volume License Key (GVLK) gets a "KMS" badge, computed server-side against an embedded reference table covering every current and recent Windows client/server edition and every Office/Project/Visio LTSC/volume edition, fetched directly from Microsoft's own current documentation.
- **Shared-key grouping**: when two or more machines report the identical key (compared server-side on the decrypted value, never exposed to do this comparison), every row for that key shows a "+N more" note listing the other machines - primarily useful for KMS/GVLK keys, which are identical by definition across every machine using them, but works for any identical detected key.
- **A Delete action on every row of the Licenses > Keys table** (both the new auto-detected entries and the existing admin-configured ones) - removes just that one collected entry from the server now. By design, no suppression of future re-collection: if the same source is still detectable on that machine, it is expected and correct for the entry to reappear on its next report.

### Notes

- Closes two `docs/backlog.md` entries: "Automatic license key detection for Windows and Office" and "Delete/Add actions on the Licenses > Keys table" (only "Delete" shipped - "Add", promoting a collected key into the curated Licenses table, is a separate, still-open ask).
- Windows client version bumped (new report fields - `licenses` entries can now include detected activation keys) alongside the server/dashboard version, per this project's own client-versioning convention.
- Design: `docs/superpowers/specs/2026-10-06-license-key-detection-design.md`. Plan + ledger: `docs/superpowers/plans/2026-10-06-license-key-detection.md` / `.superpowers/sdd/progress.md`'s `wil-licensekeydetection-` entries.
- One open question, explicitly not resolved this round: a real `DigitalProductId` that is all-zero AND has the "N"-edition bit set decodes to `"NBBBB-BBBBB-BBBBB-BBBBB-BBBBB"`, which is NOT caught by the current all-placeholder check (that check only catches the non-N all-'B' case) - whether a real MAK- or digital-license-activated Windows 8+ machine actually produces this exact byte pattern was investigated but not confirmed (no such machine was available this session). Revisit if a false-looking "real" key is ever reported from a MAK/digital-license machine in practice.

## [0.89.0] - Dashboard: new Security card (Critical-KB clients, top clients by missing updates, missing updates by severity)

### Added

- **A new "Security" card on the main Dashboard**, after Hardware, matching the existing Software/Hardware cards' single-stat + bar-chart layout: a "Clients with a Critical missing update" count, a "Top clients by missing updates" bar chart (top 4), and a "Missing updates by severity" bar chart (Critical/Important/Moderate/Low/Unspecified, counting each distinct missing KB once fleet-wide, not once per affected machine).
- Entirely dashboard-side: `/api/v1/clients` already returns each client's full `wsusMissingUpdates` array unredacted, so this needed no new endpoint and no server-side change. Windows-only (the field has no Linux equivalent) - Linux clients are excluded from all three the same way other Windows-only dashboard tiles already are.

### Notes

- Closes `docs/backlog.md`'s "dashboard vulnerability-focused tiles" entry, with one deliberate scope cut agreed with the user: a Windows-vs-Office split for the severity breakdown was dropped rather than built now, since today's WUA scan code (`WsusScanner.cs`) never reads the `Categories` property that would carry a product classification - adding that is new, unverified-live WUA interop (this file's own header: COM calls here "MUST be verified live... not unit-testable"), a materially bigger and riskier change than the rest of this feature. Re-open a fresh backlog entry if the product split is wanted later.
- Live-verified with 3 synthetic client reports covering overlapping KBs across clients, multiple severities including an unclassified one, and multi-client ranking - all three tiles matched the expected counts exactly, including the fleet-wide KB dedup (one KB missing on 2 clients counted once in the severity chart, once per client in the ranking chart).

## [0.88.1] - Backlog cleanup: orphaned session pruning, top-nav dropdown exclusivity, stale nav hints

### Fixed

- **A login session that's never presented again (tab closed, cookie discarded) and that no later login happens to sweep out either used to sit in the server's in-memory session store indefinitely.** `IsWebRequestAuthorized` now prunes expired sessions unconditionally on every request reaching it, not only when that request's own cookie turns out to be expired - closing the one remaining gap in session cleanup. `sessionStore` only ever holds a handful of concurrent admin sessions, so the added dictionary walk is negligible; no new timer or background thread.
- **Opening one top-nav dropdown (Inventory/Operations/History & Logs) while another was already open left the first one open too**, both visibly overlapping. Each button's own `click` handler calls `stopPropagation()` (needed so the click doesn't immediately re-close the menu it just opened via the document-level closer) - which also stopped the click from ever reaching that same document-level closer, the only thing that closed a *different*, already-open dropdown. Each button now explicitly closes every other open dropdown before toggling itself.
- **Two stale nav cross-references from today's own Settings redesign (0.87.0)**: the Outbound proxy hint (Settings > Server) and two internal code comments still pointed WSUS cab schedule/status at "Settings > Credentials", which is where it lived before today's move into Settings > Windows - both corrected. Two more stale `docs/api-reference.md` mentions of the pre-nav-restructure "Logging > Ingestion"/"Logging > Debug" and "Deploy > Actions" names corrected to their current "History & Logs > System Logs" / "Operations > Agent Actions > Actions" equivalents (present-tense usages only - the file's historical "as of vX.Y.Z" mentions of old names were deliberately left as-is, since those correctly describe what a past release was called at the time).

### Notes

- Closes two residual items from `docs/backlog.md`'s session-pruning and dashboard-wide IA-pass entries, plus a newly-found stale hint - see that file for the full writeup.
- `docs/pending-readme-updates.md` gained a consolidated entry describing the current final nav/Settings/Push & Schedule/Clients-table shape (0.86.0-0.88.0), superseding the several older, now-stale intermediate entries already in that file - none of which were rewritten, per this project's own README-update cadence (batched at release prep, not per-task).

## [0.88.0] - Clients table: all status badges consolidated into one Status column

### Changed

- **The Clients table has a new "Status" column**, right after "Computer". Every status badge (USB storage, AWAITING REPORT/STALE, TOKEN MISSING/TOKEN MISMATCH, WU SERVICE UNAVAILABLE) now lives there instead of being scattered across the Computer and Client cells - the Computer cell goes back to just name/platform/domain/IP addresses, and the Client cell to just the version number. A row can show several badges at once (e.g. a stale client with a USB drive and a token mismatch); the column wraps them rather than showing only one.
- No sort, filter, CSV export, or underlying data behavior changed - sorting by the Client column already keyed off the raw `clientVersion` field, never the badge markup, so moving the badges out had no sort-key impact. Live-verified with a synthetic client carrying all 4 badge types at once, including the row's expand/details panel (now `colspan="11"`, up from 10) and the table's existing horizontal-scroll handling on narrow viewports.

### Notes

- Backlog: `docs/backlog.md`'s "unify the Clients table's status badges into one dedicated column" entry closed. Both scoping risks it flagged turned out to be non-issues once checked against the real code: the version column's sort key never depended on badge markup, and the table has no column-visibility/reorder feature to account for.

## [0.87.1] - Push & Schedule: WinRM/SSH credential fields unified and aligned

### Fixed

- **Operations > Agent Actions > Push & Schedule's WinRM credentials and SSH credentials blocks now share one layout.** Each block's credential-source dropdown (a mode selector, not a credential value) sits on its own full-width row; when "Manual credentials" reveals the username/password fields, they sit side by side in two equal-width columns instead of WinRM cramming all 3 fields into one row while SSH stacked its fields one per row at mismatched widths. Username and password now always share the same width in both blocks.
- No field id, label, validation, or Save/schedule behavior changed - purely the grouping/width of already-existing fields. Verified live across Global/Manual/SSH-key credential-source modes and at a narrow (480px) viewport, where the new grid wraps to one column per row with no overflow - the same failure mode a past version of this page's layout hit once already with a wider field set, deliberately avoided here by keeping WinRM and SSH as two separate full-width blocks rather than placing them side by side.

### Notes

- Backlog: `docs/backlog.md`'s "Push & Schedule page: credential-block cleanup" entry closed. The original ask ("two-column, matching Windows schedule's layout") turned out to rest on a wrong premise - Windows schedule is actually a narrow single column, not two-column - and a separate, seemingly contradictory backlog note asked for the opposite (WinRM matching SSH's old stacked layout). Resolved with the user by proposing a third option that satisfies both the literal "two-column" request and the "password width matches username width" request at once, rather than picking one of the two older, conflicting notes blindly.

## [0.87.0] - Settings: per-block cards, Network/HTTPS and Log retention/Diagnostics merged, WSUS moved into Windows

### Changed

- **Every Save-button block in Settings > Server/Windows/Linux is now its own full-width card**, matching how "Connection status" already looked, instead of a divider-separated sub-section packed inside one large shared card.
- **Settings > Server**: "Network" and "HTTPS" merged back into one "Network" block with one Save button (HTTP port/Enable HTTP, HTTPS port/Enable HTTPS, HSTS); "Log retention" and "Diagnostics" merged back into one "Log retention & Diagnostics" block with one Save button. Both merged blocks still POST to the same `/api/v1/server/settings` partial-update endpoint - no server-side change. 7 blocks become 5.
- **Settings > Windows**: "WSUS offline scan file" moved in from Settings > Credentials, positioned in document order between "Windows updates install window" and "Third-party software install window" - it's a global Windows-updates-adjacent setting, not a per-client credential. The block's fields, Save/Download-now buttons, and their behavior are unchanged; only its tab and load-on-visit wiring moved. Settings > Credentials keeps its other 4 blocks (Windows Client update credentials, Software repository, Linux Client update credentials, SSH key).
- **Fixed the Settings > Linux spacing bug**: "Linux client targeting" and "Install defaults" used to sit side by side in a `.updates-top-row` two-column flex row; since each has its own Save button and different content heights, `align-items: stretch` left a large empty gap under the shorter column's Save button before the row's shared divider. Fixed by removing the row entirely - both blocks, plus "Client self-update", are now plain full-width stacked cards sized to their own content. `.updates-top-row` itself (shared with Operations > Agent Actions > Push & Schedule's own 3-column row) was left untouched; only Settings > Linux's usage of it was removed.
- No field label, help text, validation, or default value changed anywhere in this release - purely block grouping and card treatment. No server-side or client-side (`.cs`) behavior changed.

### Notes

- Design: `docs/superpowers/specs/2026-10-06-settings-cards-regroup-design.md`. Plan + ledger: `docs/superpowers/plans/2026-10-06-settings-cards-regroup.md` / `.superpowers/sdd/progress.md`'s `wil-settingscardsregroup-` entries.
- Before this release shipped, a full live-screenshot sweep of every dashboard section (Dashboard, all 3 top-nav dropdowns, Software Catalog's nested tabs, Agent Actions' 3 sub-tabs including Push & Schedule, Task History, System Logs, all 5 Settings tabs) confirmed no other spacing regression existed beyond the known Settings > Linux bug this release fixes.

## [0.86.0] - Nav replaced again: Inventory/Operations/History & Logs/Settings

### Changed

- **The top-level nav was fully replaced a second time**, now grouped by what kind of work the admin is doing rather than by software-lifecycle stage: `Dashboard | Inventory▾ | Operations▾ | History & Logs▾ | Settings`.
  - **Inventory** - Clients, Hardware, Software (Windows), Services (Linux) (all unchanged, just relocated), plus Licenses (moved out of its own standalone top-level button, keeping its own Catalog/Sources/Keys sub-tabs unchanged).
  - **Operations** - "Software Catalog" (Windows updates and Third-party software, under a new 2-level tab pattern: an outer Windows-updates/Third-party-software switch, with Windows updates keeping its own existing Missing-updates/Catalog sub-tabs nested inside); "Agent Actions" (merges the old Fleet > Actions, the standalone Push & Schedule button, and Fleet > Agent updates into one destination with 3 flat sub-tabs - Actions / Push & Schedule / Update Package - every form unchanged, pure UI regrouping, since Actions and Push & Schedule's push button already shared the same `InstallJob` dispatch mechanism underneath).
  - **History & Logs** - "Task History" (3 sub-tabs merging Software > History > Installs, Logging > Installs [renamed "Agent Push Jobs"], and Software > History > WSUS Downloads - still 3 independently-sourced tables, just grouped under one destination, no data-model merge); "System Logs" (Ingestion + Debug, Logging's remaining general diagnostics).
  - Every badge (install-job activity, outdated-client counts) now lives on the Operations dropdown button.
  - Every hash from every prior nav generation this project has ever had still resolves to its correct new destination - verified end to end.
- Purely a dashboard routing change - no server/client behavior changed, no page's internal fields/forms/tables changed beyond a handful of stale "Fleet >"/"Logging >"/"Software >" nav-location references in hint text and code comments, corrected to match.

### Notes

- Design: `docs/superpowers/specs/2026-10-06-nav-restructure-v2-design.md`. Plan + ledger: `docs/superpowers/plans/2026-10-06-nav-restructure-v2.md` / `.superpowers/sdd/progress.md`'s `wil-navrestructurev2-` entries.
- Supersedes the Fleet/Push & Schedule/Software/Logging structure shipped as 0.85.0/0.85.1 earlier today - that structure is retired, not just extended.
- A data-architecture inventory of every dashboard section (what it shows, where the data comes from, platform scope) was written ahead of this phase to ground the redesign discussion: `docs/dashboard-data-architecture.md` (as-of-0.85.1 snapshot, not a living doc).

## [0.85.1] - Follow-up fixes from live review of the nav redesign

### Fixed

- **The Software > History sub-tab strip (Installs / WSUS Downloads) visually disappeared while viewing WSUS Downloads.** Root cause: the sub-tab strip's HTML position was placed between `installHistoryView` and `softwareJobHistoryView`, immediately before the Installs section - but `wsusDownloadLogView` (the WSUS Downloads section) sits earlier in the document, so the strip rendered *after* that section's content instead of above it. The strip's `hidden` toggle itself was always correct (confirmed via its logic); this was purely a DOM-ordering bug, invisible in an accessibility-tree inspection and only caught by looking at the actual rendered page. Moved the strip to sit before both sections so it renders above whichever one is active.
- **Settings > Security reordered**: the authentication block (Admin password + Login lockout) now comes first, Certificate second - previously the other way around.

### Changed

- **"Push & Schedule" is now its own top-level nav button** (between Fleet and Software), rather than a Software-dropdown item - it's a frequently-used destination on its own, not naturally a sub-item of "Software." Its badges (outdated-client counts, active-push indicator) moved with it.

## [0.85.0] - Retired the Install nav button; "Software" now means one thing everywhere

### Changed

- **The top-level nav no longer has a separate "Install" button.** Its three sub-tabs moved to where they semantically belong: "Actions" (remote client commands) and "Package" (renamed "Agent updates" - the WIL agent's own self-update) are now in the Fleet dropdown, alongside the rest of "things about machines." "Updates" (renamed "Push & Schedule" - WinRM/SSH credentials-triggers, install schedules, Linux targeting) moved into the Software dropdown, next to the catalogs it actually pushes.
- **Logging's "Software" and "WSUS Downloads" sub-tabs moved into a new "History" destination inside the Software dropdown**, with their own two-tab strip (Installs / WSUS Downloads). Logging now has only Ingestion/Installs/Debug - all general server/client diagnostics, nothing software-lifecycle-specific left mixed in. "Software" now refers to exactly one thing everywhere it appears in the dashboard: the catalog → push → history lifecycle of third-party software and Windows updates - never installed-inventory (that stays in Fleet) and never an unrelated client action.
- Every old bookmarked hash for the retired "Install" button and the moved Logging sub-tabs still resolves to its new location.
- Purely a dashboard routing change - no page's internal content (fields, forms, tables) changed, no server/client behavior changed.

### Notes

- Design: `docs/superpowers/specs/2026-10-06-top-nav-redesign-design.md`. Plan + ledger: `docs/superpowers/plans/2026-10-06-top-nav-redesign.md` / `.superpowers/sdd/progress.md`'s `wil-topnavredesign-` entries.
- Phase 2 of the dashboard-wide navigation/IA pass (phase 1: the Settings page reorganization, 0.84.0).

## [0.84.0] - Settings page reorganized into Server/Security/Credentials/Windows/Linux

### Changed

- **The Settings area's 5 sub-tabs were regrouped from Server/Windows/Linux/Certificate/Admin password into Server/Security/Credentials/Windows/Linux.** Certificate, Admin password, and Login lockout now live together under a new "Security" tab. Windows Client update credentials (WinRM), Software repository, WSUS offline scan file, Linux Client update credentials (SSH), and the SSH key block - all previously scattered inside the platform-organized Windows/Linux tabs despite being about how the server reaches clients, not client behavior - now live together under a new "Credentials" tab. Windows and Linux keep only their platform-specific settings (AD, install defaults, install windows, self-update, targeting). Old bookmarked hashes (`#certificate`, `#admin`, etc.) still resolve to the new Security tab.
- **Every settings block now has its own Save button**, replacing the 3 shared buttons that previously each covered several unrelated blocks at once (one combined Server-tab save spanning Inventory/Network/HTTPS/Ingestion-Token/Log-retention/Diagnostics, one spanning all of Windows' AD/install-defaults/install-windows/self-update, one spanning all of Linux' targeting/install-defaults/self-update). 14 new independent Save buttons in total. The three risk-confirmation dialogs that used to guard the combined Server save (network-disruption, HTTPS certificate risk, ingestion-token disable) now each live on their own single-purpose button. Purely a dashboard change - the `/api/v1/server/settings` endpoint already applied partial updates per posted key, so no server-side behavior changed.

### Notes

- Design: `docs/superpowers/specs/2026-10-05-settings-page-redesign-design.md`. Plan + full execution ledger: `docs/superpowers/plans/2026-10-05-settings-page-redesign.md` / `.superpowers/sdd/progress.md`'s `wil-settingsredesign-` prefixed entries.
- Phase 1 of the larger "dashboard-wide navigation/IA pass" backlog item.

## [0.83.0] - Known-meaning lookup for common installer exit codes

### Added

- **Software job history now shows a short explanatory tooltip (ℹ) next to a failed attempt's error message**, when the exit code matches a known meaning for that installer's packaging format - e.g. MSI standard codes like `1603`/`1618`/`3010`, or the one verified MSU/WUA code seen in this fleet. New `installerFormat` field (the lowercased file extension reported by the client, e.g. `msi`/`msu`/`cab`/`exe`) and `exitCodeMeaning` field on each attempt returned by `GET /api/v1/software-repository/attempt-history`. `exitCodeMeaning` is computed fresh on every read from a small, deliberately non-exhaustive, format-keyed lookup table - never persisted, so correcting or expanding the table's wording later instantly applies to already-recorded history too. Falls back to today's bare "installer exited with code N" for anything not in the table. Independent of the stuck-lock hint (0.82.0/0.82.1) - the two badges can appear together on the same row.

### Notes

- Design: `docs/superpowers/specs/2026-10-05-installer-exit-code-lookup-design.md`. Plan: `docs/superpowers/plans/2026-10-05-installer-exit-code-lookup.md`.
- Closes the backlog idea "small lookup table for common installer/exit codes in job-history error messages" (2026-09-30).

## [Windows client 0.14.0] - Reports the installer's packaging format

### Added

- The client now reports `installerFormat` (the catalog entry's file extension, lowercased, no leading dot) alongside each job result, feeding the new server-side exit-code lookup above. Purely additive reporting - no change to how any installer is actually run.

## [0.82.2] - Dashboard cleanup; hardened self-test cleanup against transient flakes

### Fixed

- **Removed the redundant explanatory hint paragraph** above the WinRM credential-source dropdown on Deploy > Client updates - its content duplicated the dropdown's own option labels and the saved-account hint already shown below it.
- **A self-test (`TestLinuxKnownHostsRoundTrip`) occasionally failed on an unguarded temp-directory cleanup** (an antivirus scanner or a not-yet-released file handle briefly holding a file inside the directory being deleted) - test-only, no production behavior change. Found and fixed the same gap in 12 other self-test cleanup blocks that had it too, not just the one that had actually been observed to flake.

## [0.82.1] - Stuck-lock hint now covers the whole repeated-failure chain, not just the first one

### Fixed

- **The stuck-lock hint (0.82.0) only ever flagged the FIRST fast failure right after a timeout-kill** - every later attempt against the same orphaned lock (which keeps failing the same way until the machine is rebooted) showed no hint at all, since its own immediately preceding attempt was itself a fast-fail rather than the original timeout-kill. The hint now carries forward through the whole chain as long as the exit code keeps matching the already-hinted previous attempt, so an admin looking at a machine that's been stuck for days sees every affected row, not just the one right after the original kill. Stops propagating the moment the exit code genuinely changes (e.g. an admin edits the catalog entry and now hits a real, unrelated error), so it never over-fires on an unrelated failure.
- Softened the hint's own wording - it no longer claims the attempt "failed quickly" (the detection never actually measured duration, only that the exit code wasn't -1 again; a long-running attempt that happens to fail with a non-timeout code could have triggered a misleading claim there).

### Notes

- Found during this feature's own final whole-branch review, immediately after 0.82.0 shipped - neither gap was visible from any single task's own diff, since both only show up when thinking through the full repeated-failure scenario the feature was built for.

## [0.82.0] - Detect a stuck single-instance install lock

### Added

- **Software job history now flags a failure that looks like a stuck single-instance install lock**, surfaced as a "⚠ possible stuck lock" badge next to the error message. Found via a real incident: an installer killed by the 30-minute install timeout can leave its own single-instance lock orphaned, so every later attempt against that same catalog entry on that same machine fails immediately instead of actually installing. The hint is a generic signature match - the immediately preceding attempt for the same (computer, catalog entry) pair was killed by the timeout, and this attempt also failed but exited quickly with a different code - not a lookup of what any specific exit code means, so it works for any installer that hits this pattern, not just the one that surfaced it. New `diagnosticHint` field on each attempt returned by `GET /api/v1/software-repository/attempt-history`, independent of the installer's own `errorMessage`.
- **The Windows client now tries a graceful close (`CloseMainWindow`) before the hard kill** when an installer hits the 30-minute timeout, waiting up to 15 more seconds. Most `/quiet`-style installs never create a window and are unaffected; for the minority that do (typically one hung on a dialog no one can ever see, in a service session), this gives it a chance to exit and release its own lock on the way out instead of guaranteeing it gets orphaned.

### Notes

- Design: `docs/superpowers/specs/2026-09-30-stuck-install-lock-diagnostics-design.md`. Plan: `docs/superpowers/plans/2026-09-30-stuck-install-lock-diagnostics.md`.
- A real plan-writing gap caught during task review, worth remembering: the detection algorithm as originally specified never actually fired against real traffic, because the client always posts a separate "running" record before every attempt's result, and that record - not the genuinely previous completed attempt - was always what the scan found first. Fixed before merge by skipping "running" candidates and continuing the scan backward; the regression test was rewritten to go through the real two-endpoint client flow (job-start, then job-result) instead of only the result endpoint, which is what let the bug through the first review pass.
- Does not build the separate, already-logged backlog idea for a general installer-exit-code lookup table - this hint is a generic signature match, unrelated to that idea.

## [Windows client 0.13.0] - Tries a graceful close before killing a timed-out installer

### Added

- Same as server 0.82.0 above: tries `CloseMainWindow()` with a 15-second grace period before the existing hard `Kill()` on a timed-out install, best-effort and unaffected on the common `/quiet`-install case. The stuck-lock detection itself is entirely server-side (no other client-visible change).

## [0.81.1] - Fix a cross-pipeline install race found in final review

### Fixed

- **The windowsUpdate and thirdPartySoftware check cycles could run at the same time**, since splitting them into independent timers (0.81.0/client 0.12.0) gave each its own reentrancy guard but nothing serialized the two against each other. Concretely this meant two installers could run concurrently on the same machine with no coordination, and each cycle's job-success cache save could silently clobber the other's - a job that had just succeeded could lose its "already installed" record and get harmlessly but needlessly reinstalled on the next cycle. Both pipelines' full check-and-run body now runs under one shared lock; each keeps its own independent schedule/settings, only execution is serialized.
- **An existing deployment's configured software check interval or install window silently reverted to the default on upgrade to 0.81.0/0.12.0**, because the config-file loader only read the new split key names. The windowsUpdate side now falls back to the old pre-split keys when the new ones are absent, so an already-configured nighttime-only install window (for example) keeps working across the upgrade instead of quietly turning off.
- Corrected the 0.81.0 CHANGELOG entry below: the old-client migration impact is worse than originally stated (see its updated wording), and the settings-migration note now reflects the fallback above.
- Documentation: `docs/parameters-reference.md` and `docs/threat-model.md` updated to the real current settings keys and endpoint names; `docs/api-reference.md`'s route count and a dangling cross-reference corrected.

### Notes

- Found during the plan's own final whole-branch review (`docs/superpowers/plans/2026-09-30-split-software-job-types.md`), after all 6 tasks had already passed individual review - neither gap was visible from any single task's own diff.

## [Windows client 0.12.1] - Fix a cross-pipeline install race found in final review

### Fixed

- Same fix as server 0.81.1 above: the windowsUpdate and thirdPartySoftware check cycles now serialize against each other instead of being able to run concurrently, closing a job-success-cache race and preventing two installers from running at once.

## [0.81.0] - Independent windowsUpdate/thirdPartySoftware check-in, install windows, and force-install-now

### Added

- **Windows-update and third-party-software catalog jobs now run on fully independent pipelines** instead of sharing one check interval, one install window, and one force-trigger. Each catalog type gets its own check-interval setting (`Windows updates check interval` / `Third-party software check interval`, Settings > Windows), its own install-window block (`Windows updates install window` / `Third-party software install window`, same defaults as before: off, 02:00-04:00 UTC, 30-minute spread), and its own force-install-now action - both per-row ("Install Windows updates now" / "Install third-party software now") and bulk ("...on selected") on the Clients page, alongside the unchanged "Rescan WSUS now"/"on selected" buttons.
- New endpoints: `GET /api/v1/client/windows-update-jobs`, `GET /api/v1/client/third-party-software-jobs`, `POST /api/v1/clients/install-windows-updates-now`, `POST /api/v1/clients/install-third-party-software-now`.

### Changed

- **Breaking API change**: the combined `GET /api/v1/client/software-jobs` and `POST /api/v1/clients/check-now` endpoints are removed outright, replaced by the four endpoints above - no compatibility shim. A client older than 0.12.0 (this release's paired client version) stops receiving both software jobs and WSUS-scan-freshness updates (`wsusCabHash`/`forceWsusRescan`, which rode on the same removed endpoint) entirely once the server is upgraded - indefinitely, not just "until it self-updates". This only resolves automatically on a fleet that has `enableWindowsClientSelfUpdate` turned on (off by default) or whose client package is otherwise re-pushed; without one of those, an affected client stays stuck with no software jobs and no fresh WSUS scans until an admin acts.
- **Settings migration note**: `WindowsDefaultSoftwareCheckIntervalHours` and the single `SoftwareInstallWindow*` group are renamed/split into per-catalog fields. An existing deployment's persisted config file still has the old keys under their old names; the windowsUpdate side (`WindowsUpdateCheckIntervalHours`/`WindowsUpdateInstallWindow*`) falls back to them when the new key is absent, so a previously-configured check interval or install window survives the upgrade unchanged. `ThirdPartySoftwareCheckIntervalHours`/`ThirdPartySoftwareInstallWindow*` have no legacy equivalent - that pipeline did not exist before this split - and correctly start at their own hardcoded defaults (6h check interval, install window off).
- The inventory-report ack now carries `forceImmediateWindowsUpdateCheck`/`forceImmediateThirdPartySoftwareCheck` (replacing the single `forceImmediateSoftwareCheck`) and `windowsUpdateCheckIntervalHours`/`thirdPartySoftwareCheckIntervalHours` (replacing the single `softwareCheckIntervalHours`) in its `config` object.

### Notes

- Design: `docs/superpowers/specs/2026-09-30-split-software-job-types-design.md`. Plan: `docs/superpowers/plans/2026-09-30-split-software-job-types.md`.
- The one-time WinRM-push install command still seeds both new check-interval settings from a single `-SoftwareCheckIntervalHours` value at install time - only the ongoing, already-running-client configuration (Settings > Windows, or a learned value pushed from the server) is independent per catalog. Splitting the install-time value too would require its own follow-up touching the deployment scripts, not part of this change.

## [Windows client 0.12.0] - Runs independent windowsUpdate/thirdPartySoftware check cycles

### Added

- **The client now polls, times, and force-checks windowsUpdate and thirdPartySoftware catalog jobs on two fully independent cycles** (separate timers, separate intervals, separate force-check flags from the server) instead of one shared cycle covering both. The WSUS-scan-freshness check (cab hash/`forceWsusRescan`) stays attached to the windowsUpdate cycle only, unchanged.

## [0.80.0] - Rescan WSUS on multiple machines at once; renamed "Check now"

### Added

- **"Rescan WSUS on selected"**: the Clients table's bulk-select bar (added for "Check now" below) now also offers a bulk WSUS rescan trigger, reusing the same multi-select checkboxes and the existing per-machine `rescan-now` endpoint - one POST per selected machine, same summary-count reporting as the "Install" bulk action.

### Changed

- **The "Check now" button (per-row and bulk) is renamed to "Install WSUS/soft now"** ("Install WSUS/soft on selected" for the bulk form) - the original name undersold what it does: it doesn't just check, it runs any pending install job (WSUS/KB or third-party software) immediately. No behavior change, no API change - only the dashboard-facing label and its internal identifiers.

## [0.79.0] - "Check now": trigger a software-job check on a client's next contact

### Added

- **An admin can force a Windows client to check for pending software jobs (KB/third-party installs) on its very next server contact**, instead of waiting up to `SoftwareCheckIntervalHours` (default 6h). Modeled on the WSUS "Rescan now" feature shipped earlier the same day - an ephemeral per-computer flag, delivered via the client's much more frequent hourly inventory-report ack this time (not the software-jobs response itself), since the whole point is to make the client poll sooner than its own interval would.
- **A "Check now" button** next to the existing "Rescan WSUS now" button on a Windows client's expanded row (Clients page).
- **Multi-select on the Clients table**: a checkbox column (Windows rows only - the underlying mechanism has no effect for Linux clients, which have no separate software-job poll to accelerate), a "select all" header checkbox scoped to the currently visible page, and a "Check selected now" bulk action reporting how many of the selected machines were successfully requested.

### Notes

- Design: `docs/superpowers/specs/2026-09-30-check-now-design.md`.
- Both this feature's per-row button and the existing WSUS one share a known, not-yet-fixed discoverability problem (tucked inside a client's expanded row) - tracked separately in `docs/backlog.md` for a future joint placement redesign.

## [Windows client 0.11.0] - Runs a forced software-job check when the server requests one

### Added

- **The client now runs an out-of-cycle software-job check immediately if the server's inventory-report ack requests one**, instead of only checking on its own `SoftwareCheckIntervalHours` cadence.

## [0.78.3] - "Already in Catalog" indicator on Missing updates

### Added

- **A KB already covered by a Catalog entry now shows a "✓ In catalog" badge instead of the "+ Add catalog entry" button**, on the Missing updates page. Client-side only - cross-references the Catalog data already loaded into the dashboard, no server/API change. A disabled catalog entry still counts as "already in catalog" (it's a deliberate decision, not a gap to prompt filling again).

### Notes

- Design: `docs/superpowers/specs/2026-09-30-missing-kb-in-catalog-badge-design.md`.

## [0.78.2] - "Add catalog entry" from Missing updates now pre-fills Name and File path

### Fixed

- **Clicking "+ Add catalog entry" on the Missing updates page used to jump to a blank Catalog entry form**, leaving an admin to type both the Name and a placeholder File path by hand - the exact manual-typing step that produced the real trailing-separator bug fixed in 0.77.2. Now pre-fills `Name` (the KB's own reported title, falling back to its bare KB id if no title was reported) and `File path in share` (`windows-updates\<kbId>`, always a valid non-folder placeholder) alongside the KB ID/target-mode pre-fill that already existed.

## [0.78.1] - Scheduled/manual WSUS cab downloads no longer risk crashing the whole server

### Fixed

- **`PerformWsusCabDownload` (the scheduled and manual "Download now" cab-fetch path) ran with no exception guard on its ThreadPool worker thread.** An unhandled exception there - e.g. a transient file lock while recording the download-log entry - would, by default .NET Framework behavior, terminate the entire server process instead of just failing that one download attempt. The identical per-KB download path already got this guard during the automatic-KB-download feature's own review; this closes the same gap on the older, cab-download code path it was deliberately left out of at the time. Found and flagged during that earlier review, not from an observed crash.

## [0.78.0] - WSUS missing-KB scan freshness

### Added

- **A successfully-installed KB now disappears from the Catalog page's "targeted" count immediately**, instead of staying stuck indefinitely. Previously, the only thing that refreshed a machine's missing-KB status was a full WUA rescan, which only ran when Microsoft published a new `wsusscn2.cab` - an event with no relationship to what this project itself just installed. Found live: KB5029497 installed successfully (confirmed via the real `MsiInstaller` log) but the Catalog page kept showing the machine as "targeted" regardless.
- **A configurable maximum scan age** (`WsusScanMaxAgeDays`, default 7 days, Software > Windows updates settings) now forces a full rescan even when the cab hash hasn't changed, bounding any other kind of staleness (a reimage, a manually-applied update, etc.) that the optimistic per-install update above doesn't cover.
- **A "Rescan WSUS now" button** on a Windows client's expanded row (Clients page) lets an admin force an immediate rescan of one machine on its next check-in, without waiting for either of the above.

### Notes

- Full design: `docs/superpowers/specs/2026-09-30-wsus-scan-freshness-design.md`.

## [Windows client 0.10.0] - Age- and force-aware WSUS rescan triggers

### Added

- **The client's existing WSUS scan-trigger check now also rescans when the last scan is older than the server's configured `WsusScanMaxAgeDays`, or when the server has flagged this machine for an immediate rescan** - previously it only ever re-ran when the server's `wsusscn2.cab` hash changed.

## [0.77.3] - Live download progress for the WSUS cab and per-KB downloads

### Added

- **Both the WSUS cab download and the per-KB "Download" button now show live progress** ("12.4 / 39.7 MB (31%)") instead of a static "Downloading..." message, updating every 3 seconds while the download is in flight.

### Notes

- Found live: an admin reported no way to tell whether a click on "Download" was actually progressing or stuck. Full rationale: `docs/superpowers/specs/2026-09-29-download-progress-design.md`.

## [0.77.2] - A catalog entry's file path can no longer be saved as a bare folder

### Fixed

- **A Windows update catalog entry with a folder-only `relativePath` (no filename - the placeholder shape typed before a KB's real download has completed, e.g. `windows-updates\Windows 10\`) could be saved successfully, then got dispatched as a real install job against a file that doesn't exist.** The client's own file copy against a path ending in a separator throws a raw OS "invalid name" error, not one of the specific error types the client already handles cleanly - every targeted machine failed identically and repeatedly ("Синтаксическая ошибка в имени файла, имени папки или метке тома") until an admin noticed and manually disabled the entry. Found live: the same failure recurring hourly across 4+ real fleet machines for one KB, and once for another KB whose real file hadn't finished downloading yet. `relativePath` validation now rejects anything ending in `\` or `/` at save time - a placeholder value is still fully supported (e.g. `windows-updates\KB1234567.pending`), it just needs to look like a file, not a folder. If such a placeholder ever does get dispatched before its real download completes, the client now correctly reports a clean "file not found" error instead of the cryptic OS message.

## [0.77.1] - Auto-created .exe update entries no longer default to a guaranteed install hang

### Fixed

- **An auto-created `.exe`-based Windows update entry got no default install arguments at all**, unlike `.msu` (which already defaulted to `/quiet /norestart`). Running an installer with zero arguments means it starts fully interactive - and since the client runs as a Session-0-isolated Windows service, any window the installer tries to show is permanently unreachable, so the install just hangs until the 30-minute watchdog kills it. Found live: KB5029497 (a real `vstor_redist.exe` update) failed this way identically on every one of 5+ real attempts on a real fleet machine. Auto-created `.exe` entries now default to `/S` (the same default already used for a manually-added third-party `.exe`) - not universally correct for every installer convention, but a real working default for many, and never worse than running fully interactive. An admin can still override it per KB via Edit.

## [0.77.0] - Automatic KB installer download

### Added

- **A "Download" button on any Missing-KB Catalog entry fetches the real installer file directly from Microsoft**, into the `windows-updates` repository share - closing the loop on the previous manual-only file placement step. Disabled with a tooltip until a client has reported a real download URL for that KB. Manual trigger only this pass - no scheduled/automatic downloading.
- **The WSUS Downloads log now shows which item each attempt was for** - the real KB id for a per-KB download, or `wsusscn2.cab` for the existing shared cab download.

### Notes

- A live proof-of-concept found that a server-side WUA search is unreliable for this purpose - it only returns updates applicable to the server's own machine, not the fleet's. The architecture instead has the Windows client resolve each missing KB's real download URL during its existing WUA scan (a real, previously-unknown WUA behavior this same proof-of-concept uncovered: the download content lives one level down, inside `BundledUpdates[0]`, not on the top-level update object). The server fetches the URL on a manual click, reusing the outbound-proxy infrastructure already built for `wsusscn2.cab`.
- Live-verified end-to-end against a real KB (KB5029497, a ~40MB Visual Studio Tools for Office Runtime update) on a scratch server: real download, real file at the deterministic path, real download-log entry, real Catalog UI state (button disabled/enabled, real polling to completion).
- Full design: `docs/superpowers/specs/2026-09-29-wsus-kb-file-download-design.md`.

## [Windows client 0.9.0] - Resolves each missing KB's real download URL

### Added

- **The client's existing WUA scan now also resolves each missing update's real download URL** (`WsusScanner.ScanForMissingUpdates`), reported alongside the KB id it already sends. Enables the server to fetch the actual installer file without running its own, less reliable WUA search.

## [0.76.2] - Missing-KB targeting no longer breaks on a pre-existing entry's old kbId format

### Fixed

- **A catalog entry auto-created before the 0.75.0 kbId-format fix could silently target nobody forever, even after new clients started reporting the KB as missing** - that fix only changed what NEW detections produce; an already-persisted entry kept its old bare-digit `kbId` (e.g. `"5099539"`) permanently, which no real client's `"KB" + digits` report (`"KB5099539"`) would ever match. Reported live: a KB showing 0 targeted clients stayed at 0 across several page visits, and only started showing the real count after the entry was manually re-saved. Every kbId comparison (job targeting, the Catalog page's Severity/targeted-count display, and auto-create's own "already catalogued" duplicate check) now normalizes both sides first, so an old entry works correctly again with no manual fix needed.

### Fixed

- **The Error column showed "Unknown" for any job with no error** - a `Running` job (hasn't failed - or succeeded - yet) or a completed `Success` (no error message at all), not just a genuine failure. Found live on a real test client's data right after 0.74.0 shipped. Now blank whenever there's genuinely nothing to report, matching this dashboard's own established convention for a field where blank is a valid, correct state (used elsewhere for free-form license fields).

## [0.76.0] - KB detection for standalone .exe update installers

### Added

- **`.exe` files in the Windows updates share are now KB-detected too**, via the same filename pattern already used as the `.msu` fallback (e.g. `windows10.0-kb5029497-x64.exe` -> `KB5029497`). No content-based extraction is attempted for `.exe` (there's no vendor-standardized embedded-metadata format the way `*-pkgProperties.txt` exists for every `.msu`) - filename-only, matching how most standalone Microsoft update installers are actually named. Flows through the exact same "Add to catalog" pre-fill and auto-create pipeline `.msu` already uses - no special-casing needed.

## [0.75.0] - Catalog severity/targeting display, Critical-only auto-install, and a real auto-create targeting fix

### Fixed

- **Auto-created Windows updates catalog entries never actually targeted any machine, ever, since the feature shipped (0.72.0).** The KB-detection functions (`ExtractKbFromFilename`/`ExtractKbFromMsuFile`) returned a bare digit string (e.g. `"5031354"`), but every real client reports its missing KBs as `"KB" + digits` (e.g. `"KB5031354"`) - the two strings never matched, so the dynamic Missing-KB targeting silently found nobody to install on. Fixed at the source (both detection functions now return the same `"KB..."` format the rest of the system already uses); a new end-to-end self-test seeds a real client report and confirms an auto-created entry actually resolves a real target, closing the exact gap that let this ship unnoticed.

### Added

- **The Windows updates catalog table now shows each entry's Severity** (for Auto/missingKb entries, aggregated live from the fleet's own scan reports) and **which specific machines are currently targeted** (a count with the real names one hover away, matching the same pattern already used on the Missing updates page).
- **A new "Only for Critical severity KBs" option**, dependent on the existing auto-create toggle: when on, an auto-matched KB still gets a catalog entry the moment it's detected (unchanged), but a machine is only actually targeted for install if its own scan reports that specific KB as Critical severity. A KB that turns out not to be Critical can always still be installed manually.

## [0.74.0] - Job-start signal and Event Log detail in Software job history

### Added

- **Software job history now shows a job going from "Running" to "Success"/"Failed"** instead of only ever showing the final result - the Windows client reports that it has taken a job immediately before running it. A `Running` row that never resolves is itself a visible signal of a stuck or silently-failed job.
- **A completed job's row can show real Windows Event Log context** for the install - the client checks the `Application` log's `MsiInstaller` source and the `System` log's `Microsoft-Windows-WindowsUpdateClient` source for entries logged during the install window, shown behind an expandable detail toggle when present.

### Notes

- Windows client only - the Linux client is untouched by this feature.
- Storage stays append-only, exactly as before - a job run now produces two log lines (start + result) sharing one client-generated correlation id instead of one, merged into a single row at display time. No migration; a pre-existing log entry renders exactly as it did before this release.
- See `docs/superpowers/specs/2026-09-28-wsus-job-logging-design.md` for the full design.

## [Windows client 0.8.0] - Reports job start, collects Event Log detail

### Added

- **The client now reports it has taken a job immediately before running it** (`POST /api/v1/client/software-jobs/start`), best-effort - a failed report never blocks or delays the actual install.
- **After running a job, the client checks the Windows Event Log** (`Application`/`MsiInstaller`, `System`/`Microsoft-Windows-WindowsUpdateClient`) for entries logged during the install window and attaches up to 5 matching entries to its result report. Best-effort, verified live against a real machine's Event Log (not unit-testable, same accepted-limitation class as the WUA COM calls this client already makes).

## [0.73.2] - Catalog toolbar layout and compact scan timestamps

### Fixed

- **The Catalog page's search box sat on its own row below the toolbar**, breaking an existing spacing rule that expected the discovered-files table, the (usually hidden) entry form, and the catalog table to sit directly adjacent - the search row silently absorbed the gap meant for the table below it. Moved into the toolbar itself, alongside "Add entry"/"Refresh discovered files", restoring the original spacing.
- **"Last scanned"/"last successful scan" messages showed a raw UTC timestamp** (`2026-09-28T11:29:24Z`) instead of a readable local date/time, on both the Windows updates and Third-party software discovered-files panels.

## [0.73.1] - Machine names on hover for Missing updates

### Added

- **The Machines count on the Missing updates table now shows the actual computer names on hover** (a native tooltip, alphabetically sorted), instead of requiring the per-machine filter to check one at a time. No server change - `computerNames` was already sent alongside the count.

## [0.73.0] - Search, sorting, and file size on the Windows updates catalog

### Added

- **The Windows updates catalog table can now be searched and sorted**, matching the Missing updates page - a text filter across name and file path, and click-to-sort on every column (Name, File path, Size, Targeting, Enabled).
- **A new Size column** shows each entry's real file size, read live from the share on every request rather than captured once at scan time - always reflects the file currently on disk, with no migration needed for entries created before this field existed. Shows "Unknown" when the referenced file can't be found (e.g. a still-conflicted candidate, or a file removed from the share after the catalog entry was created).

## [0.72.1] - Catalog page refresh and share-access logging fixes

### Fixed

- **The Windows updates catalog table didn't refresh after a scan auto-created a new entry.** "Refresh discovered files" (and the same scan run by the background timer) reloaded the Discovered-files list but never reloaded the Catalog table itself, so a newly auto-matched KB stayed invisible until the admin left the page and came back. The scan trigger now reloads both.
- **A failed software-repository scan (e.g. the share is unreachable) is now written to the Debug log**, instead of only being visible by checking the scan status API directly.

## [0.72.0] - Automatic KB detection and catalog matching

### Added

- **The server can now determine which KB article a discovered `.msu` file corresponds to on its own**, by reading the file's own embedded Windows Update manifest (no full unpack - only the small metadata is extracted) rather than guessing from the filename. A filename-based fallback still applies when content-based detection fails.
- **An opt-in setting (Software > Windows updates, off by default) automatically creates the matching Missing-KB catalog entry** for a successfully detected, non-conflicting KB that isn't already catalogued - installs then start through the existing dynamic Missing-KB targeting with no manual review. Two files resolving to the same KB are always flagged as a conflict requiring a human decision, never auto-resolved.
- **A new "Excluded computers" field on Missing-KB catalog entries** lets an admin exclude specific machines from an otherwise fleet-wide automatic rollout, without switching the whole entry to a static, hand-maintained target list.

### Notes

- Server + dashboard only - neither the Windows nor Linux client is touched by this feature.
- See `docs/superpowers/specs/2026-09-23-wsus-kb-auto-matching-design.md` for the full design.

## [0.71.0] - Sorting and filters for Missing updates

### Added

- **The Missing updates table (Software > Windows updates) can now be sorted by clicking any column header** (KB ID, Title, Severity, Machines - defaults to most-affected-first), matching every other sortable table in the dashboard.
- **New filters above the table:** a text search across KB ID and title, a severity dropdown (Critical/Important/Moderate/Low/Unspecified), and a dropdown to show only updates missing on one specific machine. The per-machine list was already sent by the server for the machine count - the filter just puts it to use.

## [Windows client 0.7.1] - Fixed the WUA offline scan crashing on every real update found

### Fixed

- **`WsusScanner.ScanForMissingUpdates` threw `COMException (DISP_E_MEMBERNOTFOUND)` on every real Windows host with at least one missing update** - the first genuine end-to-end verification of this code against a real WUA session and a real `wsusscn2.cab`, since it shipped in 0.69.0/0.7.0. `IUpdateCollection.Item` and `IStringCollection.Item` are read/write **properties** (`get_Item`/`put_Item` per Microsoft's own WUA reference), not methods - the late-bound `Type.InvokeMember` calls used `BindingFlags.InvokeMethod` instead of `BindingFlags.GetProperty`, which a real COM dispatch interface rejects outright. Everything before this point in the scan (searcher creation, offline-cab service registration, the actual search, `Count`) was already confirmed correct by the same live run - only the two `Item` accessors were wrong. Not unit-testable (real COM interop) - verified live is the only way this class of bug surfaces, exactly as this file's own comments already warned.

## [0.70.3] - Fixed WSUS scan results being silently erased every hour

### Fixed

- **A client's WSUS scan result (missing-updates list, last-scan time, and the "Windows Update service unavailable" flag) was being silently wiped out by that same client's own next routine inventory report.** The WSUS-scan endpoint correctly merges its fields onto the stored report, but the much more frequent (hourly, vs. the WSUS scan's own ~6-hourly cadence) main inventory report was rewriting the whole file from just the client's own payload, which never includes those fields. In practice this meant WSUS scan data was visible for a small fraction of each cycle and looked broken or missing the rest of the time, even when scanning was working correctly. The inventory report now carries these fields forward from the previous report, the same way it already does for AD-sync fields and USB-storage stickiness.

## [0.70.2] - Settings save confirmations that never disappeared

### Fixed

- **Outbound proxy, Software repository, and the WSUS download schedule/"Download now" save confirmations stayed on screen forever** instead of fading out like every other settings save message. They were hand-rolled instead of using the existing shared auto-hide helper - converted to use it, matching the rest of the dashboard.

## [0.70.1] - WSUS automated-download follow-up fixes

### Fixed

- **Outbound proxy and Software repository settings blocks had their fields overflowing onto the wrong rows** (Username/Password crowding into the button row instead of getting their own). Both now wrap 2 fields per row, with Save/Clear on their own row below.
- **The "Download now" button gave no indication of progress.** It re-enabled and froze on "Download started" the instant the request began - a slow real download (the file is 600+ MB) left the admin unable to tell whether it was still running, had failed, or had already finished, which could lead to clicking it again while unsure the first click had done anything. It now polls the real cab status until the attempt completes (or a 10-minute safety timeout) and shows the actual result automatically.
- WSUS download failure messages now include the full exception chain (and the Win32 error code, when present) instead of a bare top-level message, so a real cipher/protocol failure can be told apart from other causes without needing a fresh manual repro.

## [0.70.0] - WSUS cab automated download + outbound proxy

### Added

- **The server can now fetch `wsusscn2.cab` directly from Microsoft, instead of requiring an admin to download and copy it in by hand.** A new weekly/monthly + time-of-day schedule (Settings > Windows) triggers it automatically, or an admin can click "Download now" at any time; manual placement still works exactly as before and simply gets overwritten by the next successful automated download.
- **A new outbound proxy setting (Settings > Server)** - host/port/optional username/password - used by the cab downloader when the network requires one; empty host connects directly. Named and built generically so a future server-initiated download feature can reuse the same setting.
- **A new "WSUS Downloads" Logging sub-tab** records every automated and manual download attempt, with a categorized failure reason (network/proxy unreachable, a bad response from Microsoft, or a local disk-write failure) instead of a generic or silent error. The Settings > Windows status card also shows the most recent attempt's outcome.

### Fixed

- The new "WSUS Downloads" log's "Clear log" button always failed with a 404: a route-dispatch ordering bug let the generic catalog-item `DELETE` handler intercept the exact-match `download-log` route before it could run. Caught during this feature's own dashboard verification, before release.

### Notes

- Server + dashboard only - neither the Windows nor Linux client is touched by this feature.
- See `docs/superpowers/specs/2026-09-23-wsus-automated-download-design.md` for the full design, including what's deliberately out of scope (a separate cab-signature check beyond what WUA already verifies, multiple/failover proxies, automatic retry-on-failure).

## [0.69.1] - GPO/WinRM deploy no longer trusts a stale installed-version marker

### Fixed

- **`Deploy-ClientGpo.ps1` (shared by both the GPO startup-script path and the WinRM bulk-push path) tracked "installed version" via a private `client-version.txt` marker file, written only by this same script right after it performed an install/reinstall.** The client's own self-update mechanism (`ApplySelfUpdateFromServerCore`) swaps the exe and restarts the service through a completely separate path and never touched that marker - so a machine that self-updated one or more times since its last GPO/WinRM deploy had the marker frozen on a stale, older version than what was actually running. This produced a misleading "Installed version" log line during every subsequent deploy, and could force an unnecessary service stop/reinstall on a machine that was already exactly current. Fixed by reading the real currently-installed exe's own reported version via the same `Get-ExeVersion` mechanism already used for the new package - both sides of the comparison now go through one function, so they can no longer drift apart. `client-version.txt`/`Get-InstalledVersion`/`Save-InstalledVersion` are removed entirely; only a legacy-cleanup step (migrating an old bare-root install to the current layout) still removes a stray leftover copy of that file if one exists.

## [0.69.0] - WSUS offline compliance scanning

### Added

- **Managed Windows clients can now be checked for missing Windows Updates against an admin-provided offline scan file (`wsusscn2.cab`), using the real Windows Update Agent (WUA) applicability/supersedence engine rather than hand-rolled KB comparison.** An admin manually places the cab file in the server's `_wsus` data folder; each client learns the file's hash on its existing software-jobs poll and re-scans only when it changes. Missing updates are reported per client and aggregated fleet-wide on a new Missing-updates sub-tab (Software > Windows updates), each with a "+ Add catalog entry" action.
- **The Windows Updates catalog gained a second targeting mode.** A catalog entry can now target "every machine whose most recent scan reports this exact KB as missing" instead of a static hostname list - an admin sources one installer and adds one catalog entry, and every affected machine (present and future) picks it up automatically through the existing install-job pipeline, with no per-machine targeting step.
- A new Dashboard tile and a Fleet > Clients badge surface machines whose Windows Update service (`wuauserv`) was unavailable the last time a scan was attempted.

### Notes

- v1 is manual-cab-placement only - no automated fetching from Microsoft, no proxy support. See `docs/superpowers/specs/2026-09-22-wsus-offline-compliance-design.md` for the full design and what's explicitly deferred.
- The Windows client also moves to this version (`0.7.0` -> new capability, the WUA scan). The Linux client is untouched - this feature is Windows-only.

## [0.68.0] - Server hardening & duplication cleanup (full-project review, Workstream 2 of 3)

### Fixed

- Four POST device-ingestion routes now run the CSRF/Content-Type gate before being dispatched, closing a gap reachable only when `RequireIngestionToken` is off.
- `QuoteArgument` now correctly doubles a backslash run preceding a quote (standard Windows argument-escaping rule) instead of only escaping the quote itself; `force-windows` push targets are validated again (NetBIOS-aware pattern) instead of skipping validation entirely.
- `SecretProtector` now logs a DPAPI encryption failure to the Windows Event Log with the real field name, instead of a hardcoded "AD password" message via the opt-in debug log; `GET /api/v1/server/settings` exposes `encryptionAtRestDegraded`.
- The Linux update schedule now clears a missed one-time push instead of firing it late and unannounced at the next service start, matching the Windows schedule's own existing behavior.

### Added

- A client report whose source IP changes from a previously-known one for the same computer name is now flagged (`identityIssue`) for admin review, without blocking the report.
- `docs/threat-model.md` documents two invariants that already limit a forged report's practical impact, and corrects the device-ingestion-endpoint count from two to four.

### Changed (internal, no behavior change)

- `BuildSecurityHeaders` replaces 5 hand-assembled copies of the same response-header block.
- `LoadJsonRecordList`/`ExtractIdFromPath` primitives now back all 5 simple catalog stores (licenses, license key sources, Windows updates, third-party software, certificate history).
- `SoftwareCatalogSpec` consolidates the Windows-Updates/Third-Party-Software catalog CRUD handlers.
- `UpdateClientDescriptionCore`/`DeleteClientReportCore` consolidate the Windows/Linux client-description-edit and client-delete handler pairs.
- `src/WilLinuxSshCommon.ps1`, `src/WilWinRmCommon.ps1`, `src/WilAclCommon.ps1` replace several previously-duplicated PowerShell functions shared between the Install-*/Uninstall-* script pairs that run on the server host - including a real fix to `Invoke-PlinkWithAuth`'s host-key-changed warning, which had drifted to give the wrong advice in the uninstaller's copy.
- Removed dead `ParseDpkgSearchOutput` from the Linux client (superseded by `ParseDpkgSearchBatchOutput`, zero production callers).

## [0.67.0]

### Added

- **The server now serves a detached signature alongside each client self-update package's hash, when one exists.** `BuildWindowsClientUpdateInfo`/`BuildLinuxClientUpdateInfo` include `sigNet35`/`sigNet40`/`sig` fields (base64) whenever a `.sig` sidecar file sits next to the corresponding package file - produced by the new `src/Sign-ClientRelease.ps1` (see `docs/self-update-signing.md`). No new server settings: whether a client requires/verifies the signature is a client-side, install-time decision (see the Windows/Linux client entries below), not something a possibly-forged HTTP response should be able to toggle.

### Fixed

- **Windows client self-update integrity relied on a hash delivered over the same channel as the update itself** - detecting corruption, not tampering. A LAN attacker able to intercept an inventory report could forge the ack's `config.update` and get an arbitrary payload executed as SYSTEM on every self-update-enabled client, verified only against a hash the same attacker controls. Closed via the client-side changes below - this server-side change only supplies the signature data those changes verify.
- **`HKLM\SYSTEM\CurrentControlSet\Services\WindowsInventoryLiteClient`'s ACL let any local user read the fleet's ingestion token.** Windows service registry subkeys inherit `BUILTIN\Users: ReadKey` from their parent by default - verified live - so any local account on any managed Windows machine could read `WIL_INGESTION_TOKEN` and use it against the server, including pulling the software-repository share password in plaintext via the existing connection-info endpoint. This is a client-side fix (see the Windows client entry below); noted here since it closes a real server-facing exposure.

## [Windows client 0.6.0]

### Added

- **Two new install-time flags, `-RequireHttpsSelfUpdate`/`-RequireSignedSelfUpdate` (both off by default), let an admin require HTTPS and/or a valid RSA/SHA256/PKCS#1v1.5 signature before the client will apply a self-update.** Deliberately client-side settings, not server-pushed - a flag delivered in the same response this feature defends against forgery on would let the same attacker simply omit it. The signature itself is verified against a public key pinned in the client binary; the matching private key is self-managed by whoever builds releases (`docs/self-update-signing.md`), no external CA involved. Both default off so no currently-working self-update deployment is silently affected until an admin opts in.

### Fixed

- **`HKLM\SYSTEM\CurrentControlSet\Services\WindowsInventoryLiteClient`'s registry key is now explicitly restricted to Administrators+SYSTEM**, at install time (`Install-Client.ps1`, `Deploy-ClientGpo.ps1`) and on every runtime ingestion-token rewrite (`ApplyLearnedIngestionToken`) - closing the `BUILTIN\Users: ReadKey` inheritance gap described above. Verified via a real ACL read-back in both Pester and the client's own self-test suite (admin-aware: an Administrator identity gets the full assertion, a non-admin identity's read being denied is itself the proof the restriction works, since the same read would have succeeded before the fix).

Windows client 0.5.3 -> 0.6.0 (MINOR - new capability, not just a bugfix). Server/Linux-client versions bumped alongside it in this same release for the shared self-update-hardening theme, not because of any cross-component dependency.

## [Linux client 0.3.0]

### Added

- Same two enforcement flags as the Windows client above (`--require-https-self-update`/`--require-signed-self-update`, both off by default), verified via `crypto/rsa.VerifyPKCS1v15` against the same signature format.

### Fixed

- **The Linux client applied any server-advertised self-update version+hash with no check that it was actually newer than the running binary.** A stale rebuild or a restored old backup left in `LinuxClientPackagePath` could silently roll the entire Linux fleet backwards, with hash verification passing (the hash matches the old-but-authentic build) and no warning. The Windows client has always guarded against exactly this; the Linux client now ports the same `IsVersionNewer`/`ParseVersionParts` logic and refuses to apply anything not strictly newer than its own version.

## [0.66.0]

### Added

- **Every Logging subtab (Ingestion, Installs, Software, Debug) now has a "Clear log" button that empties it immediately, independent of its own automatic age/count retention policy.** Previously the only way to shrink any of these four logs was to wait for its own retention window - no admin-facing way existed to force-clear one on demand. Gated by a plain browser confirmation (matching this dashboard's existing bar for every other irreversible "Delete"-shaped action, not a stronger multi-step gate) and recorded to the debug log when clearing happens, so an admin clearing a log right after a real incident doesn't erase the only trace it happened. Four new `DELETE` endpoints, one per log, matching each log's own existing `GET` route.

## [Windows client 0.5.3]

### Fixed

- **The Windows client persisted server-learned state (interval overrides, the license key source catalog) through two separate files with two separate read/write function pairs** (`learned-config.json` for intervals, a standalone `license-key-sources-cache.json` for license keys) despite both being the exact same shape of thing - a JSON blob written after a successful report, read back to survive a restart. Unified into one file (`learned-config.json`, unchanged name and shape for the fields it already held) and one read/write pair (`LoadLearnedState`/`SaveLearnedState`), with `ApplyInventoryAckResponse` now loading the shared state once per ack, letting each recognized field mutate it, and saving once at the end rather than once per field. The wire format (every JSON key name in the ack response) is completely unchanged - this is a client-internal persistence refactor only, with no effect on the server or on what an old client sees from a new server or vice versa. 5 new self-tests, including one proving the specific property this refactor exists to guarantee: a report that updates only one learned field never loses a different field a previous report already persisted.

Windows client 0.5.2 -> 0.5.3 (PATCH - behavior-preserving refactor). Server/dashboard version untouched. One real, one-time, self-healing effect on already-deployed machines: the old standalone `license-key-sources-cache.json` is orphaned by the upgrade (never read again), so a machine's very first report after updating goes out with an empty license-key list until that same report's ack repopulates the unified cache - at most one collection interval's worth of "no license keys shown" on the dashboard, then back to normal.

## [Linux client 0.2.3]

No functional change - version bump only, to re-exercise the client self-update mechanism end-to-end against the live fleet (a version-only rebuild is exactly the trigger `applySelfUpdate` reacts to). `linux-client/prebuilt/wil-linux-client` and its `.version` sidecar rebuilt to match.

## [0.65.0]

### Added

- **`Convert-OpenSshKeyToPpk` (the in-process OpenSSH-to-PPK converter behind SSH key-auth pushes, `Install-ClientDebianSSH.ps1`/`Uninstall-ClientDebianSSH.ps1`) now supports Ed25519 and ECDSA (nistp256/384/521) keys, not just RSA.** The Windows-native `ssh.exe` this converter replaced for key-auth handled these key types fine against any target it could otherwise reach, so RSA-only (shipped 2026-09-15) was a real capability narrowing for anyone using a modern key - `ssh-keygen`'s own default since OpenSSH 8.5 is Ed25519, not RSA. Ed25519's PPK private-key content is its 32-byte seed alone; ECDSA's is its private scalar alone - both independently cross-checked against Python's `cryptography` library parsing real fixture keys through its own, separately-implemented OpenSSH-key loader, before implementation. An unsupported key type (e.g. DSA) still produces a clear, specific error rather than being silently mishandled. **Not yet live-verified against a real target** - `nistp384`/`nistp521` have full exact-byte self-test coverage but no live plink.exe/pscp.exe round-trip test at all; Ed25519 and `nistp256` are pending the same live verification RSA's own field order was originally caught and corrected by.

### Fixed

- **`ToBase64Lines` (the same script pair) returned its line list bareback, which PowerShell's pipeline-output unwrapping collapses to a plain string whenever the list has exactly one element** - silently reachable only by the new Ed25519 and ECDSA-nistp256 key types (their private-key material is short enough to base64-encode onto a single 64-character line; RSA's own output never fits in fewer than several lines, so this was never triggered before). Under this file's `Set-StrictMode -Version 2.0`, the resulting `.Count` access on what was assumed to still be a list throws `PropertyNotFoundException` - found and fixed during this same feature's own implementation, before it ever shipped broken.

## [0.64.0]

### Added

- **A new "Software install window" setting (Settings > Windows) restricts when the Windows client is allowed to actually run pending Windows Update/third-party-software catalog jobs, with a stateless per-request jitter ramp so a fleet doesn't converge on the exact same instant when the window opens.** Previously, `SoftwareCheckIntervalHours` controlled only how often a client checked in - once it found a job, it ran immediately regardless of time of day, which could mean installs (and any resulting reboot) landing during business hours, and no coordination at all between machines that happened to check in around the same moment. Off by default (existing behavior unchanged unless explicitly configured): a UTC time-of-day window (supporting a range that spans midnight, e.g. 22:00-06:00), plus an admin-configurable jitter period (default 30 minutes) that ramps admission probability from 0% right as the window opens up to 100% once the jitter period has elapsed, spreading different machines' first successful check-in across that ramp-up instead of all of them landing in the same instant. Enforced entirely server-side in `SendClientSoftwareJobs` (the endpoint the client's job-check timer already calls) - `WindowsInventoryLiteClient.cs` itself is unchanged; a deferred job is indistinguishable from "nothing assigned yet" from the client's point of view.

## [0.63.0]

### Added

- **Global-mode SSH pushes (Deploy > Actions/Updates, and the scheduled Linux update push) now use a saved SSH key as well as a saved password, with an admin-configurable priority and automatic per-target fallback.** Previously, "Global" auth mode always attempted password auth and silently ignored a saved key entirely - a live bug report showed a Global-mode push failing with `Configured password was not accepted` against a target where the saved password was stale but a valid key was also saved, while manually selecting "SSH key" mode against the same target worked immediately. A new Settings > Linux "Global mode priority" dropdown (`key-first`, the default, or `password-first`) decides which credential is tried first when both are configured; if the primary is rejected specifically for a credential reason (wrong password, refused key - never a host-key mismatch or any other failure), the other is retried automatically for that one machine, independent of every other machine in the same batch push. Job results now show which method actually succeeded when a fallback occurred.

## [0.62.2]

### Fixed

- **Key-based SSH push/uninstall to a Linux client could not reach a target running a modern OpenSSH server.** `Install-ClientDebianSSH.ps1`/`Uninstall-ClientDebianSSH.ps1`'s key-auth path used Windows' built-in `ssh.exe`/`scp.exe`/`ssh-keyscan.exe`, which cannot negotiate the `sntrup761x25519-sha512@openssh.com` key-exchange algorithm recent OpenSSH versions offer (confirmed live against a real Debian 13/OpenSSH 10.0p2 target - `choose_kex: unsupported KEX method ...`). Both scripts now route key-auth through the already-bundled `plink.exe`/`pscp.exe` (previously only used for password-auth), which already handles this algorithm correctly. Since `plink`/`pscp` cannot read an OpenSSH-format private key directly, a new in-process converter (`Convert-OpenSshKeyToPpk`, pure PowerShell/.NET, no new bundled tool) produces PuTTY's `.ppk` format once per script run - `puttygen.exe` and Pageant were both investigated as alternatives and confirmed unusable for headless conversion on Windows (see `docs/superpowers/specs/2026-09-15-ssh-key-auth-via-plink-design.md` for the full investigation). RSA keys only - Ed25519/ECDSA/DSA keys, which `ssh.exe` previously accepted (against any target it could otherwise reach), now produce a clear "only RSA keys are supported" error instead; a passphrase-protected key produces a similarly clear error instead of a confusing native-tool failure. The old `ssh-keyscan`/`ssh-keygen`-based host-key-pinning machinery is removed from both scripts entirely, since both auth modes now share PuTTY's own `-hostkey` fingerprint check.

## [0.62.1]

### Fixed

- **`--console` mode exited within about a second of starting whenever launched without a real interactive console attached** (a script, CI, or an automation tool with stdin closed or piped) - `Console.ReadLine()` returns `null` immediately on stdin EOF instead of blocking, so the server bound its port, printed its startup banner, and shut down again almost instantly. Any external check performed even a moment later (`netstat`, a browser, an HTTP client) correctly saw nothing listening, looking exactly like a bind failure rather than an already-finished process - this was the real cause behind this project's own recurring "scratch server won't bind" flakiness (see `docs/backlog.md`). `Main` now checks `Console.IsInputRedirected`: a real interactive console still gets the original "Press Enter to stop" behavior unchanged, while a non-interactive launch blocks on Ctrl+C instead (`Console.CancelKeyPress`), staying up until deliberately stopped. Verified empirically: launching with stdin redirected from `/dev/null` previously exited in ~732ms; it now stays up and keeps answering requests indefinitely.

269 self-tests (unchanged - this fix is in `Main`'s console entry point, not covered by the self-test harness per this project's own convention of verifying console-mode/HTTP-handler behavior live rather than via stream-mocked tests), 166/166 Pester unchanged (no `.ps1` file touched).

## [0.62.0]

### Added

- **The server's debug log (`_logs/debug.log`, Settings > Diagnostics > "Enable debug log") is now viewable from the dashboard and automatically bounded in size and age.** Previously an admin had to open the file directly on the server's disk, and the file had no cap at all - a real troubleshooting session this project ran into grew it to roughly 100 printed pages before anyone thought to check. Two new settings, `Debug log retention (days)` (default 7) and `Debug log max size (MB)` (default 10, capped at 100), bound the file the same way the other three logs already are (oldest content dropped first, checked opportunistically on write, not a dedicated timer). A new Logging > Debug subtab renders the file's current content via a new `GET /api/v1/server/debug-log` endpoint, gated by the same session-cookie admin authorization every other dashboard data route already requires. Free-text search across the log was considered during design and deliberately deferred - see `docs/backlog.md`.

### Fixed

A final whole-branch review of the feature above, before considering it fully ready, found 4 Important issues and 4 Minor ones - all fixed within this same release rather than shipping and patching separately:

- **`GET /api/v1/server/debug-log` raced with `DebugLogger`'s own writer, risking a sharing-violation `IOException` on either side.** The endpoint read the file with plain `File.ReadAllText`/`FileInfo`, uncoordinated with the internal `writeLock` that `DebugLogger.Log`'s append and `PruneIfNeeded`'s rewrite both hold - and `Log`'s catch-all silently swallows a write failure, so a concurrent read could silently drop a log line during the exact troubleshooting session the log exists for. New `DebugLogger.ReadCurrent` reads under the same `writeLock`; `SendDebugLog` now calls it instead of touching the file directly.
- **`debugLogMaxSizeMb`'s upper bound (originally 1000 MB) was unsafe.** `PruneIfNeeded`'s rewrite path loads the whole file into a `List<string>` while holding `writeLock` - at ~1.1 GB (cap plus slack) this risks `OutOfMemoryException` on .NET Framework, silently swallowed by `Log`'s catch-all, which could disable pruning forever at large configured sizes. Lowered the maximum to 100 MB (still 10x the default) in the settings validation, the config-load validation, and the dashboard's input `max` - reflected directly in the "Added" entry above rather than as a separate change.
- **A multi-line logged message (e.g. `ex.ToString()`, used at several `DebugLogger.Log(options, "Error", ...)` call sites) broke the "one line = one timestamp" invariant the prune logic depends on.** Only the first line of such a message got a timestamp; orphaned continuation lines could never be removed by the age filter, and if one ever ended up physically first in the file, the age-based prune trigger was silently disabled for that file's remaining life (only the size cap kept working). `DebugLogger.Log` now sanitizes the whole final message (escaping embedded CR/LF), not just caller-embedded sub-values - both layers coexist, since sanitizing a sub-value (e.g. a client-reported computer name) guards against a forged extra line from that one source, while sanitizing the whole message guards the entry boundary itself against embedded CRLF from any source, internal exception traces included.
- **`docs/api-reference.md` was never updated for this feature.** Added `debugLogRetentionDays`/`debugLogMaxSizeMb` to the `GET /api/v1/server/settings` field list and the `POST` validation-range list, plus a new `### GET /api/v1/server/debug-log` section matching the existing ingestion-rejections section's style.
- `PruneDebugLogLines` had a `<= 0` guard for `maxSizeBytes` but not for `retentionDays` - a bare `new ServerOptions()` used outside `Parse()` defaults `DebugLogRetentionDays` to 0, which would otherwise make every parseable line look infinitely old and wipe the log via the age filter alone. Added the matching guard.
- The dashboard's Debug tab now shows the configured size cap and formats the size in MB once above ~1 MB (`"2.3 MB / 10 MB cap - <path>"`), instead of always showing raw KB with no cap for context.
- Corrected an inaccurate self-test comment (`TestSendDebugLogLargeFileWithNonAsciiExceeds16MbLimit` claimed "~3.5MB of UTF-8 on disk"; the actual marker/repeat-count math is ~11.5MB).
- `PruneIfNeeded` now checks the cheap `FileInfo.Length` size threshold before the extra file open in `TryGetOldestLineTimestampUtc`, skipping that second open whenever the file is already over the size cap (pruning is needed either way). The common under-cap case still needs both checks, since the age-only trigger has to keep working there too - documented as a partial, behavior-preserving optimization rather than a full fix.

269 self-tests (up from 257), 166/166 Pester unchanged (no `.ps1` file touched).

## [Windows client 0.5.2]

### Added

- The client now has real, automated test coverage for its self-update logic - previously entirely unverified by any test (`docs/backlog.md`'s own "No automated test harness exists for WindowsInventoryLiteClient.cs at all" gap, closed here). Mirrors the server's own hand-rolled `--self-test` convention - no new dependencies, this project has never used NuGet/MSBuild for testing. `ApplySelfUpdateFromServer` was split into a thin real entry point and a new, injectable `ApplySelfUpdateFromServerCore` returning a `SelfUpdateOutcome` enum instead of void - production behavior (log messages, decisions, side effects) is unchanged, this is a testability-only refactor. 18 new self-tests cover the already-pure `IsVersionNewer`/`BuildSelfUpdateCmdScript` plus all 9 branches of the self-update decision logic, including a regression-shaped test for the exact ack shape that broke self-update fleet-wide in the `[0.61.2]` incident above.

Windows client 0.5.1 -> 0.5.2 (PATCH - test-only, no production behavior change). CI now also runs `--self-test` against both built client targets.

## [0.61.5]

### Fixed

- **CI never actually ran the C# self-test suite against a real, freshly-built server+client set.** `SelfTest.Tests.ps1` (invoked from the "Run PowerShell tests" step) builds the server-under-test into an isolated `$TestDrive` path with no client exe beside it, so the two self-tests that need one (`GetExeVersion` spawns the target file with `--version` - it can't be faked cheaply) silently skip their own real work there. That step also runs before CI's own build steps populate `.\build\` at all. Added a new CI step, `.\build\WindowsInventoryLiteServer.exe --self-test`, right after the build steps - by then `build\` has the real server and both real client targets, so this is the actual gate those two tests never had. No change to `SelfTest.Tests.ps1`/`Build-Server.ps1` - the local Pester run stays a best-effort check, this is purely additive.

257/257 self-tests, 166/166 Pester green.

## [0.61.4]

### Changed

- **Removed the "Ingestion token" field from both deploy-package forms (Deploy > Package, Windows and Linux).** Both already fell back to the server's live token when the field was left blank (`ResolveEffectiveToken`) - the field only ever existed to support an override nobody wanted, and could show a stale value after a token rotation. The generated packages now always use the current token; the forms say so.
- **Linux package's "Install path" field is gone too** - the server-side default (`/opt/windows-inventory-lite`) was never actually wired to a setting and stays exactly as it was. Both package forms now show a plain reference line naming where their client installs (`/opt/windows-inventory-lite` for Linux, `%ProgramData%\WindowsInventoryLite\client-data` for Windows), replacing the removed input.
- `IngestionRejectionEntry`'s doc comment now lists all 8 real endpoint tags this log actually records against, not the 3 it was written for originally.

### Fixed

- **Linux client: `applySelfUpdate` had no root check at all**, unlike `config.go`'s own established convention for this class of privileged operation - a non-root invocation would reach the download and binary-swap attempt and only fail there with a permission error instead of skipping cleanly. Fixed by injecting the root check as a testable parameter (mirroring the existing `download`/`verify` injection), the same pattern already used to add this check safely without gutting existing test coverage (a bare inline `os.Geteuid() == 0` was tried first and reverted for exactly that reason).

Server 0.61.3 -> 0.61.4, Linux client 0.2.1 -> 0.2.2 (Windows client unchanged - no client-side C# touched). 257 self-tests (unchanged), 166/166 Pester green, Go build/vet/test clean including a new regression test for the root-check gate.

## [Linux client 0.2.2]

### Fixed

- `applySelfUpdate` now skips cleanly on a non-root invocation instead of reaching the download/swap attempt and failing there with a permission error - see the server entry above for the full behavior. Independent of the server/dashboard and Windows client version numbers, per this file's own versioning note.

## [0.61.3]

### Added

- Self-test coverage for the two client-package download endpoints (`GET /api/v1/client-package/update-download`, `GET /api/v1/linux-client-package/update-download`): the actual 200-success path (exact response bytes matched against the target file/binary on disk) and acceptance of the previous ingestion token within its overlap window, for both platforms. Both were previously only live-verified manually against a scratch server - a real gap, since the negative paths (missing token, bad target, missing file) already had self-tests but the success path never did. No behavior change - test-only.

257 self-tests (4 new, up from 253), 166/166 Pester green (unchanged - no `.ps1` touched).

## [0.61.2]

### Fixed

- **Windows self-update was silently broken for the entire already-deployed fleet by 0.61.1's own per-target version-field split.** Splitting the ack's shared `version` field into `versionNet35`/`versionNet40` (see 0.61.1 below) dropped the plain `version` key entirely - but every client already in the field at that point was still running a build from before that split, and its `ApplySelfUpdateFromServer` only checks `update.ContainsKey("version")` to decide whether an update exists at all (per-target hash selection was already correct and unaffected). With the shared key gone, no already-deployed Windows client could ever see an update again, through self-update or otherwise - a real deadlock, since the only way to deliver the fix was self-update itself. Caught live testing against a real fleet client (`KLG-WS10-010`, still on 0.5.0) on a test server already fully updated to 0.61.1 with 0.5.1 packages staged and both self-update toggles on: the scheduled task self-update creates was never registered, so nothing else it was told to be. The server now emits both the legacy `version` field (for any pre-0.61.1 client) and the correct `versionNet35`/`versionNet40` pair (for anything built from this fix onward) in the same response. New self-test assertion guards against dropping the legacy field again. Linux was never affected - its ack only ever had one build target, so its `version`/`sha256` shape never changed.

No client rebuild needed for this fix - server-only. 253 self-tests (unchanged count, one new assertion added to an existing test), 166/166 Pester green.

## [0.61.1]

### Fixed

- **Self-update's version/hash lookup was reachable without a valid ingestion token whenever "Require ingestion token" is off (a real, documented, supported low-security mode) and client self-update is enabled.** `BuildWindowsClientUpdateInfo`/`BuildLinuxClientUpdateInfo` (two subprocess spawns and file hashes per request) now sit behind the same strict, unconditional token check `licenseKeySources`/`ingestionToken` already use, so an anonymous or garbage-token caller can no longer force this cost on every request.
- **The self-update ack's `version` field wasn't split per download target, unlike `sha256`.** It always reported the net40 build's version regardless of which target a given client would actually download, so a net35 client could briefly see a version string that didn't match the bytes it was about to fetch. Now `versionNet35`/`versionNet40`, mirroring the existing `sha256Net35`/`sha256Net40` split.
- **Windows client self-update could silently do nothing while its own log claimed success, spin forever on a stuck service stop, or apply a server-side version regression as a downgrade.** `RunHelperProcess` now checks `schtasks.exe`'s actual exit code instead of assuming success; the generated swap script's stop-wait loop is now bounded (matching its own start-wait sibling) and both `move` steps are checked, with explicit rollback-to-backup on a failed swap; a new ordinal version comparison refuses to apply anything that isn't strictly newer than the client's own reported version.
- **Linux client: three real bugs found by review.** `reloadAndRestartTimer` called bare `systemctl` resolved through `PATH` instead of the existing absolute-path constant its own sibling code specifically exists to avoid (a documented local-privilege-escalation shape on this project's target distros); a custom ingestion token containing `$` could be silently corrupted on write (`regexp.ReplaceAll` interprets `$` in replacement text as submatch-expansion syntax even with no capture groups in the pattern - auto-generated tokens never hit this, an operator-chosen one could); a failed self-update binary write left an orphaned partial file behind instead of being cleaned up.
- **Dashboard: the "Rescan" button (Windows Updates / Third-Party Software) silently did nothing on a genuine transport failure or a session-expiry 401 mid-click**, with no indication to the admin that the rescan never actually ran. Both now surface the failure via an alert.
- **`New-ClientGpoPackage.ps1` wrote its generated startup script - which embeds the plaintext ingestion token - to disk before restricting its ACL**, the same "write first, restrict later" ordering already fixed everywhere else in this project. Now creates the file empty, restricts it, then writes.
- **`Install-Wizard.ps1` used `[ordered]@{...}`, a PowerShell 3.0+ construct, despite declaring PS2.0 support** - a real, confirmed-in-production floor. On genuine PS2.0 this broke the wizard before it could even show its menu. Now builds the same ordered dictionary via `New-Object`/`.Add()`.
- **`Install-ClientWinRM.ps1`/`Uninstall-ClientWinRM.ps1` had no elevation check before writing to WinRM TrustedHosts**, unlike five sibling scripts already hardened for this. Both now require an elevated session up front.

Found by a full-project review (server security/logic, Windows client, Linux client, dashboard, PowerShell scripts - 6 parallel passes). 253 self-tests (1 new, a regression test proving the token-gate fix - up from 252), 166/166 Pester green under Windows PowerShell 5.1. A handful of Minor/systemic findings from the same review (a pre-existing settings-save race also present in `ChangeAdminPassword`; two narrow non-atomicity windows in the Linux/Windows self-update file-swap sequences; a self-caught, cosmetic-only timer-field race) were deliberately left as-is - see `docs/backlog.md` for the reasoning behind each.

## [Windows client 0.5.1]

### Fixed

- Self-update resilience fixes - see the server entry above for the full behavior. Independent of the server/dashboard version, per this file's own versioning note.

## [Linux client 0.2.1]

### Fixed

- `systemctl` PATH-resolution, ingestion-token `$`-corruption, and self-update cleanup fixes - see the server entry above for the full behavior. Independent of the server/dashboard and Windows client version numbers, per this file's own versioning note.

## [0.61.0]

### Added

- **Managed Windows and Linux clients can now self-update, as an opt-in supplement to the existing WinRM/SSH push.** Two new Settings toggles ("Enable client self-update" in Settings > Windows and Settings > Linux, both off by default) make the `config` object on both inventory acks include an `update` field whenever a reporting client's version doesn't match the currently-built package - reusing the exact same version-comparison logic the WinRM/SSH push scheduler already uses. On Windows this carries `version`, `sha256Net35`, and `sha256Net40` (one hash per build target, since a net35 and net40 client independently pick their own download target and must verify against that specific file's own hash - not a single shared hash, which would silently fail verification for whichever target wasn't hashed); on Linux (one build, not two targets) it's `version`/`sha256`. Two new ingestion-token-authenticated endpoints (`GET /api/v1/client-package/update-download?target=net35|net40`, `GET /api/v1/linux-client-package/update-download`) serve the raw binary. The existing push model is unchanged and remains the only path for first-time installs.
- **Windows self-update applies via a one-time Scheduled Task, not by having the running service touch its own locked executable directly.** The client downloads and hash-verifies the new build, then registers a fixed-name (`WindowsInventoryLiteClient-SelfUpdate`) scheduled task that stops the service, swaps the file, restarts it, and rolls back to a backup on failure. The swap script itself is a fixed-name file (`wil-self-update.cmd`) inside the client's own ACL-restricted install directory, not a randomly-named temp file - see `docs/self-update-av-exclusions.md` for the antivirus-exclusion guidance this ships with, given a closely related pattern already triggered a real Kaspersky false positive against this project once before. Every step logs to the client's existing debug log when debug logging is enabled.
- **Linux self-update applies within a single run.** The one-shot binary downloads, hash-verifies, atomically swaps itself (write-then-rename, since Linux refuses to open a currently-running executable for direct writing), and immediately runs the new binary once (`--version`) as a same-run verification before committing - deferring this check to the next systemd-triggered run would not work, since a binary that fails to even launch can never run its own rollback logic.

252 self-tests (12 new self-tests added by this feature - settings round-trip, package-version lookup, config.update presence/absence under every toggle/version-match combination for both platforms, both download endpoints' auth/validation, and a regression test confirming the two Windows targets get distinct, correctly-matched hashes - net total up from 240), 166/166 Pester green under Windows PowerShell 5.1 (unchanged - the only `.ps1` file this feature touches is `Build-LinuxClient.ps1`'s version default).

## [Windows client 0.5.0]

### Added

- Downloads, verifies, and applies a self-update via a generated one-time Scheduled Task when the server advertises a newer build - see the server entry above for the full behavior. See `CHANGELOG.md`'s versioning note: this is a client-only version bump, independent of the server/dashboard version.

## [Linux client 0.2.0]

### Added

- Downloads, verifies, and applies a self-update within a single run (atomic swap + same-run `--version` verification, with rollback on failure) when the server advertises a newer build - see the server entry above for the full behavior. Independent of the server/dashboard and Windows client version numbers, per this file's own versioning note.

## [0.60.0]

### Added

- **Managed clients can now pick up a changed report interval or a rotated ingestion token without a reinstall or re-push.** Both inventory endpoints (`POST /api/v1/inventory`, `POST /api/v1/linux-inventory`) now include a `config` object in their ack response - `intervalHours`/`softwareCheckIntervalHours` (Windows) or `intervalHours`/`statusIntervalMinutes` (Linux), always the current fleet-wide default from two new Settings > Windows > Install defaults fields (mirroring the existing Settings > Linux ones). The Windows client applies an interval change immediately via `Timer.Change()` and persists it locally so a later service restart doesn't revert to the original install-time value; the Linux client (a one-shot binary re-invoked by systemd, no long-running process to hot-reload) rewrites its own `.timer` unit's `OnUnitActiveSec=` and reloads systemd instead.
- **Regenerating the ingestion token no longer cuts every client off immediately.** A new "Token overlap (hours)" setting (Settings > Server > Ingestion Token, default 24, 0 = old immediate-cutover behavior) keeps the previous token accepted for a configurable window after Regenerate; a client that authenticates with the outgoing token receives the new one in its `config.ingestionToken` field and persists it (registry `Environment` value on Windows, `wil-linux-client.env` on Linux) before the window closes. A client that never checks in within the window still eventually loses access - this is a known, accepted limitation (the server does not track each client's own interval), not a bug.

240 self-tests (10 new self-tests added by this feature - Windows-defaults config round-trip, ingestion-token overlap acceptance, `ReceiveInventory` config payload, and token regeneration coverage - net total up from 230), 166/166 Pester green under Windows PowerShell 5.1 (unchanged, no `.ps1` touched).

## [Windows client 0.4.2]

### Added

- Reads the new `config` object on every inventory report and applies interval/token changes live - see the server entry above for the full behavior. See `CHANGELOG.md`'s versioning note: this is a client-only version bump, independent of the server/dashboard version.

## [Linux client 0.1.6]

### Added

- Reads the new `config` object on every inventory report and applies interval/token changes live (rewrites its own systemd `.timer` unit's `OnUnitActiveSec=` and reloads systemd on a changed interval; rewrites `wil-linux-client.env`'s `WIL_INGESTION_TOKEN=` line on a rotated token) - see the server entry above for the full behavior. This bump was missed when `[0.60.0]`/`[Windows client 0.4.2]` originally shipped (`SendReport`'s signature change and the new `config.go` are real client-supported behavior changes) and is corrected here, independent of the server/dashboard version per this file's own versioning note.

## [0.59.11]

### Fixed

- **A push/GPO update to a genuine Windows 7 client on PowerShell 2.0 failed with `Get-Acl : A parameter cannot be found that matches parameter name 'LiteralPath'`** - `Get-Acl`/`Set-Acl` only gained `-LiteralPath` in PowerShell 3.0, but `Deploy-ClientGpo.ps1` (the script a WinRM push actually copies to and runs on the target) declares `#requires -Version 2.0` and used it anyway, confirmed live against a real fleet machine. Switched to `-Path` in `Set-RestrictedDirectoryAcl`/`Set-RestrictedFileAcl` everywhere they appear across the codebase (`Deploy-ClientGpo.ps1`, `Install-Client.ps1`, `Install-Server.ps1`, `New-ClientGpoPackage.ps1`, `Install-ClientDebianSSH.ps1`, `Uninstall-ClientDebianSSH.ps1`) - every one of these scripts declares the same PS 2.0 floor, and every path passed to these functions is script-built (never wildcard-shaped), so `-Path`'s wildcard expansion is a safe, behavior-preserving substitute.

230 self-tests (unchanged - no C# touched in this release), 166/166 Pester green under Windows PowerShell 5.1 (unchanged).

## [0.59.10]

### Fixed

- **The Software table's "License" button could open a new-license form instead of editing the record it looked like it belonged to.** `renderSoftwareTable`'s button-visibility check (`findLicenseForSoftware`) reads `state.licenses`, which was only ever refreshed by visiting the Licenses tab - a license added or edited elsewhere in the session stayed invisible to Software's own matching until Licenses happened to be opened again. The button itself never went stale (`data-software-license-name` is always the software's own name), but clicking it re-fetches licenses fresh and can find no match if that fetch is the first one this session, sending the admin into "add" instead of the edit they expected. `state.licenses` now loads unconditionally at page startup (same reasoning already applied to `licenseKeySources` for the same class of problem) and refreshes again every time the Software tab is opened, matching the existing Linux-client-data refresh pattern for Clients/Hardware. Live-verified: a license created with no prior visit to the Licenses tab now shows and correctly opens for editing from Software on first load.

230 self-tests (unchanged - no C# touched in this release), Pester unaffected (no `.ps1` files touched).

## [0.59.9]

### Fixed

- **Clicking a job in Logging > Installs' "Saved client action logs" table did nothing visible** - it rendered into `#installStatus`, an element in a different, currently-hidden section (left behind when the three log views were consolidated into Logging in `[0.59.0]`). The three live per-target status panels (Client Actions' `installStatus`, Deploy > Updates' `updatesStatus`/`linuxUpdatesStatus`) now share one panel inside Logging > Installs instead, reused for both a running job and a clicked historical one; a new badge on the Logging nav item shows how many jobs this dashboard is currently tracking (a job still running after a page reload isn't picked back up, same limitation the old per-trigger panels already had), replacing the inline "Starting..." text and per-target table that used to sit at each trigger button - a job that fails to even *start* (no id ever issued) now surfaces via a plain alert instead. Trust-and-retry now only appears for the job Client Actions itself started, not any job clicked from history, closing a second, related bug the same click handler had. Selecting a completed job from history no longer risks clearing a *different*, still-running job's poll timer, and the history table no longer resets its scroll position on every 3-second poll tick while a job runs. Live-verified against a scratch server (a real WinRM job against an unreachable target, watched start to finish via its badge/detail-panel transitions, plus re-selecting a completed job from history).

230 self-tests (unchanged - no C# touched in this release), Pester unaffected (no `.ps1` files touched).

## [0.59.8]

### Fixed

- **A non-elevated run of `Install-Wizard.ps1`, `Install-Server.ps1`, `Uninstall-Server.ps1`, `Install-Client.ps1`, or `Uninstall-Client.ps1` produced a confusing "Access denied" reading `server-config.json` instead of a clear "run as Administrator" message** - and, worse, that read failure was silently treated the same as "no server installed yet," which could send the install wizard into a fresh/Quick-install flow against a machine that actually already has one. All five now check for elevation up front (skipped under `-WhatIf`, so Pester can still dot-source the two `SupportsShouldProcess` scripts for unit testing) and throw immediately with a clear message. Separately, `Read-WizardServerConfig`/`Read-ServerConfig`'s catch blocks now `throw` a real read/parse failure instead of quietly returning "as if no config exists" - by the time they run, elevation is already confirmed, so a failure there is genuinely unexpected. `Uninstall-Server.Tests.ps1` now passes an isolated scratch `-ConfigPath` instead of implicitly depending on this machine's real (ACL-restricted) config file.

## [0.59.7]

### Fixed

- **Settings > Server > Log retention's fields overlapped/spread unevenly across the page.** The block reused `.general-grid`'s base template (`minmax(180px,1fr) minmax(280px,2fr) auto`), sized for a narrow field beside a wide one (e.g. a port number next to a long checkbox label) - but this block has 3 (then 2) uniform, same-shaped number inputs, which the mismatched column widths pushed apart unevenly instead of packing together. New `.log-retention-grid` modifier applies equal-width columns instead; every other `.general-grid` usage on the page was checked and left alone (all genuinely narrow+wide field pairs, not affected). Live-verified in a browser at 1600px, 1000px, and the 900px mobile-collapse breakpoint.

## [0.59.6]

### Fixed

- **The software job attempt history table showed a raw catalog entry ID instead of the software/update's name**, with no way to look one up. `SoftwareJobAttempt` now carries a new `EntryName` field, snapshotted from the matching catalog entry's current `name` at the moment `ReceiveSoftwareJobResults` records the attempt (not resolved later at display time - the entry can be renamed or deleted afterward). A new `LookupCatalogEntryName` helper does the lookup against `LoadWindowsUpdates()`/`LoadThirdPartySoftware()`; a missing/deleted entry at record time falls back to `"(deleted entry)"`. Attempt records logged before this fix have a blank `entryName` (not the `"(deleted entry)"` claim, which would be false for them) - the dashboard falls back to showing the raw entry ID in that case, same as before this fix shipped.

230 self-tests (was 226), 166/166 Pester green under Windows PowerShell 5.1 (unchanged).

## [0.59.5]

A fresh, explicitly-scoped review of the PowerShell scripts (the list of PowerShell Minor findings from the original whole-project review did not survive a context compaction - see `docs/backlog.md`) found 9 Minor issues plus 2 that turned out to be more serious than Minor. All 11 fixed here.

### Fixed

- **`Install-Wizard.ps1`'s "Install client (local) → Just refresh" silently wiped a configured ingestion token.** `ConvertFrom-ClientBinPath` reconstructs install parameters by parsing the existing service's `binPath=`, including a `--token` flag - but the token moved off the binPath into the service's registry Environment value in an earlier fix in this same series, so that parsing can never find it anymore. Calling `Install-Client.ps1` with no `-Token` unconditionally calls `Set-ServiceEnvironmentToken` with an empty value, which removes the existing token. New `Get-ServiceEnvironmentToken` (mirroring `Deploy-ClientGpo.ps1`'s own) recovers the current token from the registry separately when the binPath has none.
- **Sibling instances of the `2>&1` + `$ErrorActionPreference='Stop'` bug already fixed in `Deploy-ClientGpo.ps1`'s `Get-ExeVersion`**: `Install-Server.ps1` (3 call sites) and `Install-Client.ps1` (1 call site) had the identical unguarded `--version 2>&1` pattern, with no try/catch - worse than the already-fixed instance, since by that point the previous service/exe is already gone. Switched to `2>$null`.
- `Deploy-ClientGpo.ps1`'s directory ACL restriction ran *after* the script's first log write, which itself creates the `Logs\` subdirectory - NTFS does not retroactively apply a newly-added inheritable ACE to an already-existing child, so the log directory (and every log file in it) stayed under the weak inherited `%ProgramData%` ACL forever. Moved the ACL restriction earlier, before any log write.
- `Uninstall-ClientWinRM.ps1`'s `RemoveClientScriptBlock` captured `sc.exe delete`'s output but dropped it from the thrown error message, unlike every other `sc.exe`-wrapping helper in this codebase.
- `Install-Server.ps1`: `-CertificatePfxPath` without `-CertificatePfxPassword` produced an opaque PowerShell parameter-binding exception instead of a clear message.
- `Build-Client.ps1`/`Build-Server.ps1` never checked for an empty `.cs` source list before invoking `csc.exe`, producing a bare compiler usage error instead of a clear "no source files found" message.
- `Install-ClientDebianSSH.ps1`/`Uninstall-ClientDebianSSH.ps1` compared `-CredentialUsername` against `'root'` case-insensitively (`-eq`), even though Linux usernames are case-sensitive. Switched to `-ceq`.
- `Uninstall-Client.ps1`'s two `sc.exe query` existence-checks were missing `2>&1`, unlike every other such check in this codebase (style consistency only, not a functional bug).

### Security

- **`Install-ClientWinRM.ps1`'s `RemoteDeployScriptBlock` passed the ingestion token as a literal `-Token` argument to a `powershell.exe` process it spawns *on the remote target*** - visible via `Get-Process`/WMI `Win32_Process.CommandLine` on that machine for the run's duration. Now set as a `WIL_INGESTION_TOKEN` environment variable on the parent process instead (inherited by the spawned child automatically); `Deploy-ClientGpo.ps1` reads it as a fallback when `-Token` is not supplied, with an explicit `-Token` still taking priority.
- `New-ClientGpoPackage.ps1`'s generated `Install-ClientGpo.cmd` embeds the ingestion token in plaintext (`-Token "..."`) but had no ACL restriction, unlike the server's own equivalent generator (`GenerateCmdLines`, already hardened with `ApplyRestrictedConfigAcl`). New `Set-RestrictedFileAcl` (Administrators+SYSTEM+the identity running the build) applied to the generated file.
- `Install-ClientWinRM.ps1`/`Uninstall-ClientWinRM.ps1`'s TrustedHosts cleanup (added in the previous fix in this series) ran only after the full per-target loop completed, with no top-level try/finally - an interrupted run (Ctrl+C, a killed session) left added entries behind indefinitely. Now wrapped so cleanup always runs.

226 self-tests (unchanged - no C# touched in this release), 166/166 Pester green under Windows PowerShell 5.1 (was 161).

## [0.59.4]

### Fixed

- `RecordSoftwareJobAttempt` lacked the try/catch its sibling `RecordIngestionRejection` already has - a disk error (full disk, ACL drift, sharing violation) could propagate out through `ReceiveSoftwareJobResults` and turn an otherwise-successful ingestion into a 500 plus a full stack trace in the Windows Event Log. Now wrapped identically: logged and swallowed, since recording an attempt is a best-effort diagnostic write.
- Several JSON error-response bodies were hand-built via string concatenation (`"{\"error\":\"" + message + "\"}"`) with inconsistent, partial escaping - some replaced only embedded quotes, two call sites (an upload error and a package-import error) escaped nothing at all. A message containing an unescaped quote or backslash (an AD/WinRM/SSH error string, or admin-supplied catalog text) produced invalid JSON. New `SendJsonError` helper routes every one of these 15 call sites through the real JSON serializer instead.

### Security

- **Ingestion-token-bearing files the server generates (`Install-ClientGpo.cmd`, the Linux client package's `wil-linux-client.env` and `linux-package-settings.json`) had no ACL restriction**, unlike `server-config.json`/`licenses.json`. All three now get the same `ApplyRestrictedConfigAcl` treatment right after being written.
- **The license-key-source catalog piggybacked onto every `POST /api/v1/inventory` response was gated only by the admin-toggleable `RequireIngestionToken`** - when that toggle is off (accepted as low-risk for fake inventory submission, per this project's documented threat model), any caller received the full fleet-wide catalog of where to look for real product keys. Now always requires a real, matching token regardless of the toggle, same as `SendSoftwareRepositoryConnectionInfo`/`SendClientSoftwareJobs` - a report with no valid token is still accepted, it just never receives this catalog. Live-verified against a scratch server.
- **`AdComputerImportOUs` (admin-configured Distinguished Names) was concatenated directly into an LDAP ADsPath** (`"LDAP://" + organizationalUnitDn`) with no validation - a value containing `/` could redirect that path to a different LDAP server than intended (ADsPath syntax is `LDAP://server/DN`), relaying this server's AD service identity or explicit credentials to it. New `IsValidOrganizationalUnitDn` rejects `/` and non-DN-shaped values at save time. Live-verified.
- **License key sources' `registryPath`/`valueName` accepted any non-empty string** - this catalog fans out to every managed client (`RegistryKey.OpenSubKey`/`GetValue` there), so a control character or unreasonably long value would reach the whole fleet. New `IsValidRegistryPathOrValueName` rejects control characters and caps length at 1024; `registryHive` was already restricted. Not an attempt to restrict which registry values an admin can point this at - that is the feature. Live-verified.
- Added a comment documenting why `GetDecryptedLicenseKeysForClient`'s unlocked report-file read is intentional and self-healing (same established pattern as elsewhere in this file) - no code change, since a torn/partial read here already just returns `null`, which the caller already treats as "not found."

226 self-tests (was 224), 161/161 Pester green under Windows PowerShell 5.1 (unchanged).

## [0.59.3]

### Fixed

- **Install-Wizard.ps1's WinRM flows (menu options 3 and 6) broke the moment a real credential password was typed.** `Read-WizardAnswer -Secure` unwrapped a `SecureString` answer to plain text for the `Default`/`Mandatory` checks, but that plain string was then splatted directly at `Install-ClientWinRM.ps1`/`Uninstall-ClientWinRM.ps1`'s `-CredentialPassword`, which is declared `[System.Security.SecureString]` there - PowerShell has no implicit string-to-SecureString conversion, so the call threw `ParameterBindingValidationException` every time. Blank/default answers never hit it, which is why this went unnoticed. A new `BindAsSecureString` question flag re-wraps just this one answer before it reaches `$params` - every other `SecureString`-typed question (`Token`, `WebPassword`, ...) feeds a plain `[string]` parameter on its own target script and is unaffected.
- **`Get-ExeVersion` (`Deploy-ClientGpo.ps1`) could silently return `$null` instead of a real version**, which made `$packageVersion` never equal `$installedVersion` and forced a full reinstall on every run this hit. Switched `2>&1` to `2>$null`: the function only ever needed stdout, and `$ErrorActionPreference = 'Stop'` combined with `2>&1` is the exact pattern this project's own `Invoke-NativeAllowingStderr` (`Install-ClientDebianSSH.ps1`) already documents as unsafe for harmless native-command stderr text.
- **`Install-Server.ps1` validated `DataPath`/`ContentPath`/`ClientPackagePath`/`LinuxClientPackagePath`/`ConfigPath`/`InstallPath` for shell-unsafe characters only right before building the service's `binPath=` string** - by which point the script had already stopped and deleted the previous service and overwritten the entire prior install (exe, dashboard, WinRM/SSH scripts) via `Copy-Item`. A rejected value at that point left a half-installed, non-functional server. Moved the validation to immediately after each of these six is fully resolved (explicit parameter, saved config, or default), before any of that destructive work begins - none of the six are reassigned anywhere in between.
- **`New-ClientGpoPackage.ps1` and Install-Wizard's WinRM install flow had no way to set the software-distribution job poll interval** - every GPO package and WinRM push silently used the client's own default (6h) regardless of what an admin configured, unlike `-IntervalHours`. Both now accept/prompt for `-SoftwareCheckIntervalHours`, threaded into the generated `.cmd`'s `ARGS` line and the wizard's resolved parameters respectively.

### Security

- **`Add-TargetToTrustedHosts` (`Install-ClientWinRM.ps1`/`Uninstall-ClientWinRM.ps1`) added a computer name to WinRM's `TrustedHosts` with no validation and never removed it afterward.** `TrustedHosts` is itself comma-delimited and treats `*`/`?` as wildcards, so a target name containing one of those could inject an unintended additional entry - including a bare `*` that trusts every host this machine will ever WinRM to. A new `Test-ValidTrustedHostsEntry` check rejects commas, wildcards, and whitespace before adding an entry, and a new `Remove-TargetFromTrustedHosts` undoes exactly the entries a given run itself added (never anything that was already configured) once every target has been attempted - a workgroup/non-domain-joined trust no longer outlives the single push or uninstall operation that needed it.
- **The Linux SSH staging directory's `wil-linux-client.env` (holding the ingestion token in plaintext on the machine running `Install-ClientDebianSSH.ps1`) had no ACL restriction and was deleted with a blanket `-ErrorAction SilentlyContinue`**, unlike the sibling plink password file (`Invoke-PlinkWithPasswordFile`/`Clear-TempPasswordFile`: ACL'd to only the current user, overwritten before deletion, warns loudly on failure). `New-SystemdEnvFile` now applies the identical ACL restriction before writing content, and the install flow calls `Clear-TempPasswordFile` on this specific file before the staging directory's general cleanup.

224 self-tests (unchanged), 161/161 Pester green under Windows PowerShell 5.1 (was 149).

## [0.59.2]

### Security

- **DPAPI-decrypt-failure auth bypass**: if `WebPassword`'s stored DPAPI blob ever failed to decrypt (corrupt config, machine-key change), `FixedTimeEquals` coerced the resulting `null` and a supplied empty password to the same zero-length byte array, so an empty password was accepted as correct. `FixedTimeEquals` now treats a `null` on either side as an automatic mismatch - a `null` credential means "broken/absent", never "matches anything". `ChangeAdminPassword`'s own `alreadyConfigured` check no longer depends on `WebPassword` being non-null either, as defense in depth.
- **Scheduled Windows client-update push target spoofing**: `StartScheduledClientUpdatePush` added every reported `computerName` to its WinRM push target list with no validation, unlike the Linux scheduled-push path, which already validates via `IsValidSshTarget`. A client able to report an attacker-controlled `computerName` could redirect a scheduled push's WinRM connection. Now validated with the same `IsValidSshTarget` check, skip-not-fail, matching the Linux path's existing behavior exactly.
- **Client-side path traversal in software-job execution**: `RunOneJob` only checked `Path.IsPathRooted` on a job's `relativePath`, not that it stayed inside the catalog-type-matched subfolder (`windows-updates`/`third-party-software`) of the repository. A malicious or compromised catalog entry could point outside the intended share tree. Now canonicalized via `Path.GetFullPath` and required to stay under the correct subfolder prefix.
- **Ingestion token exposed via the Windows client service's ImagePath**: `Install-Client.ps1` and `Deploy-ClientGpo.ps1` passed `--token` on the service's `binPath=` command line, readable by any authenticated local user via `sc qc`/`Win32_Service.PathName` (`HKLM\SYSTEM\CurrentControlSet\Services\WindowsInventoryLiteClient\ImagePath`). The client now also accepts the token via a `WIL_INGESTION_TOKEN` environment variable (preferred over `--token` when both are present), delivered through the service's own registry `Environment` value - the same approach systemd's `EnvironmentFile` already gave the Linux client. `--token` still works for a standalone/manual run.
- **Install directories created with no ACL**: `Install-Server.ps1` (`InstallPath`/`DataPath`/`ContentPath`/`ClientPackagePath`/`LinuxClientPackagePath`), `Install-Client.ps1`, and `Deploy-ClientGpo.ps1` all created their install directories at plain inherited `%ProgramData%` permissions, which on a real machine grant `BUILTIN\Users` create-file rights and `CREATOR OWNER` full control of anything a local non-admin user places there - a local-user-to-SYSTEM file/DLL-planting path, since both server and client run as `LocalSystem` by default. Every one of these directories is now restricted to Administrators+SYSTEM with `ContainerInherit`/`ObjectInherit` (so files created inside them later inherit the same restriction), reapplied on every run so an upgrade over a directory an earlier version left weak gets corrected too.

### Fixed

- Several defensive-robustness issues surfaced by the same review: unbounded WMI queries with no timeout and no reentrancy guard on the client's own collection cycle (`Collect`, mirroring the existing `CheckSoftwareJobs` guard); `ManagementObject` instances from `QueryList`/`GetDisks`' physical-disk lookup were never individually disposed (COM RCW leak); `GetActivationState` could throw `NullReferenceException` on real machines with null WMI properties, and now double-queried `SoftwareLicensingProduct` only once; `ReadUninstallKey` aborted the whole registry hive walk on one bad subkey instead of skipping it; `WriteText`/`SaveSoftwareJobSuccessCache` threw on a relative `--output` path instead of treating it as "current directory"; `GetOfficeVersion` ignored `--skip-software` by unconditionally re-querying installed software for its ClickToRun fallback.

- **Windows client version bumped to 0.4.1** (independent of the server's own version above, per this project's established per-agent versioning convention - see the 2026-07-18 versioning note above) - the `WIL_INGESTION_TOKEN` environment-variable support and the robustness fixes above are genuine client-side behavior changes, and rolling already-deployed clients onto this version is exactly what this security fix calls for.

222 self-tests (unchanged - none of these fixes touch server self-testable logic beyond what `TestFixedTimeEquals` already covers, extended with three new null-handling assertions), 149/149 Pester green under Windows PowerShell 5.1 (was 141; new coverage for `Set-ServiceEnvironmentToken`/`Get-ServiceEnvironmentToken` and `Set-RestrictedDirectoryAcl`).

## [0.59.1]

### Fixed

- **Windows Updates / Third-Party Software: the discovery table and the catalog table sat flush against each other with zero gap** whenever the add/edit form between them was collapsed (the default, most common state). A `display:none` form contributes no margin, so the existing spacing rules only applied while the form was actually open. Fixed with a rule scoped to the exact table-form-table chain, verified to leave the already-correct open-form spacing unchanged.

## [0.59.0]

### Added

- **Logging consolidated into one section with Ingestion/Installs/Software subtabs.** The ingestion-rejection log (formerly the sole occupant of the top-level "Logging" tab), "Saved client action logs" (formerly embedded under Deploy > Actions), and "Software job attempt history" (formerly a Software-dropdown item) are now three subtabs under "Logging" - old bookmarks (`#logging`, `#softwarejobhistory`) still resolve to the right subtab. `installStatus`/`updatesStatus`/`linuxUpdatesStatus` (live in-session push feedback) are unaffected and stay where they are.
- **All three logs' retention settings consolidated into one Settings > Server "Log retention" block.** The software-job-attempt log's retention (previously hardcoded at 90 days / 5000 entries) is now admin-configurable, same defaults, via two new `ServerOptions` fields and the corresponding `GET`/`POST /api/v1/server/settings` fields.

222 self-tests (was 221).

## [0.58.0]

### Added

- **Licenses reorganized into its own top-level section with Catalog/Sources/Keys subtabs**, mirroring the Install section's Actions/Updates/Package pattern. "Licenses" (the manual catalog) and "License key sources" (the registry-location catalog) moved out of the Fleet dropdown into Catalog and Sources respectively - old bookmarks (`#licenses`, `#licensekeysources`) still resolve to the right subtab. New third subtab, **Keys**, lists every license key collected across the whole fleet in one sortable, paginated table (Computer/Product/Source/Key) - previously visible only one client at a time, buried inside that client's own expanded row on the Clients page. Reveal-on-demand per row, reusing the exact same decrypt-on-click endpoint and security model the per-client view already used - no new server endpoint, no change to how keys are encrypted or stored.

## [0.57.1]

### Fixed

- **Scheduled WinRM client-update push failed every time with a `ParameterBindingValidationException` on `SoftwareCheckIntervalHours`.** `StartScheduledClientUpdatePush` (the unattended push `RunClientUpdateScheduleTick` fires on its own schedule) built its `InstallJob` without ever setting `SoftwareCheckIntervalHours`, leaving it at C#'s `int` default of `0` - which `Install-ClientWinRM.ps1`'s `[ValidateRange(1, 24)]` rejects outright, aborting the whole scheduled job before it could push anything. A manual push from Deploy > Actions was never affected (its payload-parsing path already defaults this to 6). Fixed by explicitly defaulting to 6 here too, matching the sibling Linux scheduled-push function's existing `int intervalHours = 6;` pattern. 221 self-tests (unchanged), 141/141 Pester green.

## [0.57.0]

### Added

- **USB storage indicator admin toggle**: new Settings > Server > Inventory checkbox ("Show USB storage indicator", default on). When off, the Dashboard's "Computers with USB storage" tile is hidden, the per-client USB badge is suppressed in the Clients table, and the CSV export column is blanked (header stays). The client keeps reporting `hasUsbStorage` regardless of the setting, so history is not lost across a toggle flip. Backed by `ServerOptions.ShowUsbStorageIndicator`, echoed in `GET/POST /api/v1/server/settings` and `/api/v1/clients`.
- **WinRM push-install can now set the software-check interval**: `Install-ClientWinRM.ps1` gained a `-SoftwareCheckIntervalHours` parameter (default 6), threaded through a new field on the Deploy > Actions install form all the way to the constructed remote command line.
- **Deploy > Updates "select all across pages"**: selection now persists in a `state.selectedUpdates` Set keyed by platform+target, so it survives pagination/sorting/poll refreshes; a hint below the pager offers "Select all N matching" once a fully-selected page has more rows elsewhere.

### Fixed

- **USB storage indicator no longer resets to "no" when the drive is unplugged.** `client.hasUsbStorage` was recomputed live on every report with no memory of earlier collections; a new `ComputeStickyUsbStorage` (same carry-forward pattern as `ComputeAdSyncFields`) now keeps a `true` recorded once from flipping back to `false` on its own.
- **License keys tab now shows an explicit empty state** ("No license keys found for this client") instead of silently rendering nothing when a client has none.
- Three CSS spacing gaps where a margin rule had only ever accounted for one side, and a new adjacent element on the Windows Updates/Third-Party Software tabs exposed it: the discovery-scan status message running into the table below it, a second stacked heading (license keys) running into the table above it, and the discovery table running into the catalog form below it.

221 self-tests (was 215), 141/141 Pester green under Windows PowerShell 5.1 (was 139).

## [0.56.0]

### Added

- **Client-pulled software distribution**: two new admin-managed catalogs, Windows Updates (`/api/v1/windows-updates*`) and Third-Party Software (`/api/v1/third-party-software*`), each with its own dashboard tab under a new top-level "Software" nav dropdown alongside a shared "Attempt history" tab. Every catalog entry (`{id, name, relativePath, arguments, requiresReboot, enabled, targets}`) is targeted the same way a Deploy > Actions job already is - `targets` is the same plain delimited text `ExpandInstallTargets` already parses there, with one restriction specific to these two catalogs: computer names only. IP addresses and IP ranges stay valid syntax for `ExpandInstallTargets` in general, but are rejected with a `400` when saving a catalog entry here, because these jobs are polled by the client and matched against its own reported computer name rather than dialled by address the way Deploy > Actions does. There is no separate server-stored "group" entity.
- **Network-share pull, independent of both the existing WinRM/SSH push and the inventory report cycle**: the client fetches its assigned jobs from a new ingestion-token-gated `GET /api/v1/client/software-jobs` endpoint on its own check interval - a separate timer from the existing inventory collection loop, not piggybacked on `POST /api/v1/inventory` the way the license-key-source catalog is. The interval is set at install time via `--software-check-interval-hours` (default 6), exposed as `-SoftwareCheckIntervalHours` on `Install-Client.ps1` and `Deploy-ClientGpo.ps1` and preserved across a wizard-driven upgrade. The dashboard's WinRM push-install form does not offer it, so a remotely pushed client gets the default. The server never connects outbound to a client for this feature, the opposite direction from Deploy > Actions/Updates' WinRM/SSH push; the actual installer/patch files live on an admin-configured UNC share (`SoftwareRepositoryPath`) that the client reads directly, and the client keeps a local success-state cache of entries it has already run so a later cycle does not repeat them (a failed entry is retried every cycle until it succeeds or the admin disables/removes it). That cache is keyed on the entry's id together with its server-side `updatedAt`, so editing an entry in place - repointing it at a newer file, correcting wrong install arguments - makes machines that already succeeded on the old version run the corrected one instead of skipping it forever.
- **Installer dispatch by file extension**: `.msi` runs through `msiexec.exe /i`, `.msu` through `wusa.exe`, `.cab` through `dism.exe /online /add-package`, and anything else is launched directly. Only a real PE image can be started directly under `UseShellExecute=false`, so without this the Windows Updates catalog's own designed content (`.msu`/`.cab`) would fail on every attempt.
- **Automatic share-discovery scan**: the server, not the client, periodically (and via an on-demand dashboard "Refresh" button) lists files under `SoftwareRepositoryPath\windows-updates\` and `\third-party-software\` and surfaces any file not yet referenced by an existing catalog entry's `relativePath` as a "discovered" candidate in the matching tab. Promoting a candidate pre-fills its `relativePath` and an extension-based default `arguments` value into a new catalog entry; the admin still supplies the name and targeting, since discovery has no way to infer either. A scan that fails (share unreachable, bad credentials) keeps showing the previous successful scan's candidates rather than clearing them.
- **Attempt-history log**: every job result the client reports to the new `POST /api/v1/client/software-jobs/results` endpoint is appended to a persisted, count-capped history log, surfaced on the new "Attempt history" tab (computer, entry, result, timestamp/exit code) - the same shape of reporting Deploy > Actions' own job history already provides.

### Security

- `SoftwareRepositoryPassword` (paired with `SoftwareRepositoryUsername`, both optional) is DPAPI-encrypted at rest via the same `SecretProtector`/`EncryptedConfigKeys` mechanism already protecting `WebPassword`/`Token`/`AdPassword`/`LinuxUpdatePassword`. When both are configured, the client impersonates that account via `LogonUser`/`WindowsIdentity` (its own `WithSoftwareRepositoryIdentity` helper) to reach the share - the first client-side use of this P/Invoke impersonation pattern in this codebase (duplicated from the server's own equivalent helper rather than shared, since client and server are separate executables with no common assembly, matching this project's established per-file duplication convention). With no share credentials configured, the client falls back to its own running identity unchanged.
- The network share's own ACL is the entire trust boundary for this feature: a targeted client runs whatever an enabled catalog entry points it at, with no hash or signature check in this MVP. `GET /api/v1/client/software-repository-connection` returns the share password in plaintext to any ingestion-token holder, a deliberate trust extension reasoned through in `docs/threat-model.md`, which also records an unresolved, deliberately-not-yet-decided question about this credential crossing a plain-HTTP deployment in cleartext.
- All three client-facing software endpoints (`software-repository-connection`, `software-jobs`, `software-jobs/results`) require a real, matching ingestion token unconditionally - they ignore the `RequireIngestionToken` admin toggle, and fail closed when no `Token` is configured at all. That toggle's accepted risk model (documented in `docs/threat-model.md`: the token is low-sensitivity because turning enforcement off only exposes fake inventory submission) does not extend to a route handing out a share credential or the fleet's job-assignment list. Practical consequence: software distribution does not work on a server with no ingestion token configured.

- **Windows client version bumped to 0.4.0** (independent of the server's own version above, per this project's established per-agent versioning convention - see the 2026-07-18 versioning note above) - covers the new software-job poll cycle, local success-state cache, and share-credential impersonation this feature adds to the client.

215 self-tests (was 203), 139/139 Pester green under Windows PowerShell 5.1 (was 133; six new tests cover the `--software-check-interval-hours` service command line and its round-trip through the wizard's binPath parser).

## [0.55.0]

### Added

- **Admin-managed license key source catalog** (`/api/v1/license-key-sources*`, new "License key sources" dashboard tab): lets an admin define `{product, registryHive, registryPath, valueName}` entries describing where a third-party product stores its license key in the registry - no built-in list is shipped, since no reliable public "product -> registry location" database exists (verified empirically: even secondhand documentation for a real product, KriptoPro CSP, named the wrong registry value).
- **Client-side license key collection**: Windows clients now read the admin's catalog and collect any matching registry values into their inventory report. The catalog reaches clients piggybacked on the response to their existing `POST /api/v1/inventory` call (cached locally, applied starting the client's *next* collection cycle) - no new client-initiated request, no change to the client's push-only connection model.
- **Dashboard-authenticated reveal endpoint** (`GET /api/v1/clients/<computerName>/license-keys`) and a "Licenses found" sub-section in each client's expanded detail row, masked by default with a per-row "show" toggle.

### Security

- Collected license keys are DPAPI-encrypted at rest on ingest (`SecretProtector`, the same mechanism already protecting `WebPassword`/`Token`/`AdPassword`) and are stripped entirely - not merely masked - from the bulk `GET /api/v1/clients` listing. The reveal endpoint requires the same dashboard authentication (session cookie or Basic Auth) as every other management endpoint, never the ingestion token alone.

- **Windows client version bumped to 0.3.0** (independent of the server's own version above, per this project's established per-agent versioning convention - see the 2026-07-18 versioning note above) - covers the new client-side registry collection and response-cache handling this feature adds.

203 self-tests (was 197), 133/133 Pester green under Windows PowerShell 5.1.

### Fixed (2026-09-05)

- The "License key sources" dashboard tab threw every navigation except the one starting from Dashboard itself back to Dashboard - `getInitialViewState()` (used both on page load and on every `hashchange`, i.e. on every navigation except a same-view no-op) had no case for the `#licensekeysources` hash and fell through to its `dashboard` default, silently overwriting the view `setView()` had just set. The same duplicated "load data for the current view" dispatch block exists in three places in `app.js` (`setView`, the `hashchange` listener, and the page-load bootstrap) and the tab's own `active`-class highlight is a fourth - `licenseKeySources` was missing from all but the one `setView()` already had. Added it to all five.

## [0.54.10]

### Security

- **Config/key-file ACL restriction now also grants the current process's own identity**, not just Administrators/SYSTEM - matching the design `ApplyRestrictedDirectoryAcl` already used for the SSH directory. Restricting to Administrators+SYSTEM only would permanently lock out a service configured to run under a custom account (`sc.exe config ... obj=`, a supported if undocumented-by-this-project operation) the moment it saved its config once; granting the operating identity does not widen the attack surface (it's the same account already running the whole process, which already holds every secret in memory). Applied to `ApplyRestrictedConfigAcl` (server-config.json, licenses.json, the Linux known-hosts store all share it) and `ApplyRestrictedKeyFileAcl` (the SSH private key). As a side effect, this also removes v0.54.7's disclosed requirement that a non-elevated `--console` run needs Administrators/SYSTEM to save its own config - the process now always grants itself access at the same time it restricts everyone else.
- `ApplyRestrictedConfigAcl` used to silently swallow its own exception, so if the ACL restriction itself failed for some other reason, `SaveServerConfigValues` proceeded to write real secrets into a file whose ACL was never confirmed restricted. It now reports success/failure to its one caller that writes secret content immediately afterward, which aborts the save rather than writing into an unconfirmed file.
- Found while auditing the other `ApplyRestrictedConfigAcl` callers for the same pattern: `SaveLinuxKnownHosts` had the identical pre-Task-6 bug `SaveServerConfigValues` once had - it wrote real fingerprint data to a temp file before restricting it, not after. Fixed with the same create-empty-restrict-then-write ordering.

197 self-tests (was 196), 133/133 Pester green under Windows PowerShell 5.1. Live-verified: a real (unforced) admin password rotation now succeeds under a non-elevated process, and the resulting file's ACL grants exactly Administrators, SYSTEM, and that process's own identity.

## [0.54.9]

### Security

- Capped `computerName`/`hostname` length on all three ingestion endpoints (Windows, Linux inventory, Linux service-status) at 255 characters, rejected before `Path.Combine`. An unbounded value previously threw `PathTooLongException`, caught only by the outer handler, which writes the full exception to the Windows Event Log and returns `500` - reachable with zero credentials whenever no ingestion token is configured (the default until one is set).
- The embedded fallback dashboard JS (served for `/app.js` only when the real file is missing from `ContentPath`) built its inventory table via a `text()` helper that normalized but never escaped HTML, then assigned the result through `.innerHTML=` - a malicious or compromised managed client could inject markup/script that executes in the dashboard admin's session the moment this fallback is served. Added an `escapeHtml` helper (matching the real `app.js`'s own) and applied it to every client-reported field in the row template.
- `Uninstall-Server.ps1` deleted `InstallPath`/`ContentPath`/`ClientPackagePath`/`DataPath` (all read from `server-config.json`, an operator-supplied `-ConfigPath`) with no validation. Not reachable via any HTTP API (none of these keys are writable through the dashboard), but added a guard rejecting bare drive roots and well-known Windows system directories before each `Remove-Item -Recurse -Force` - a shape check rather than a `%ProgramData%`-only allowlist, since a custom `-InstallPath` is a supported, documented option.

196 self-tests (was 194), full Pester suite (133, was 129) green under Windows PowerShell 5.1.

## [0.54.8]

### Fixed

- `RunLinuxClientUninstallTarget` never re-validated `installPath` at its own point of use, relying entirely on the caller having already validated - its install-side sibling already does this as a documented "last line of defence". Currently safe (the caller is genuinely the only path in), but added the matching check for structural symmetry.
- `installJobs` (in-memory) never removed a completed job, so its `Password`/`SshPassword` fields stayed resident in memory for the server's entire uptime and the dictionary grew unbounded. A completed job is now removed from memory (the on-disk copy, which already omits those fields, remains the durable record). Also moved `job.Status`/`StartedAtUtc`/`CompletedAtUtc` writes inside the same lock other code already reads them under.
- An expired session cookie fell through to Basic Auth correctly but its `sessionStore` entry was never removed until the next successful login - it now gets pruned as soon as it's found expired.
- A present-but-blank `computerName`/`hostname` in an inventory report (as opposed to a missing one) wrote a literal `.json` file, which the dashboard's client list then silently picked up. Blank is now treated the same as missing.
- Added `form-action 'self'` to the Content-Security-Policy - `default-src` does not cover `form-action`, so this was previously unrestricted.
- Added a self-test proving a successful admin password rotation invalidates every pre-rotation session (the failure-path half of this was already covered).

194 self-tests (was 188), full Pester suite green under Windows PowerShell 5.1.

## [0.54.7]

### Security

- **The install-path check from v0.54.0-v0.54.6 was still incomplete.** `IsValidLinuxInstallPath`/`Test-LinuxInstallPathDepth`'s "starts with `/` and has at least two segments" rule was defeated by `..`/`.` traversal (`/opt/../etc` has two segments and no rejected character, and resolves to `/etc` on the remote host) and was too weak even without traversal (`/usr/bin`, `/etc/systemd`, `/var/lib` all passed and are still catastrophic under a remote `rm -rf`). Replaced with an allowlist: the value must be a real subdirectory under `/opt/`, and no path segment anywhere may be `.` or `..`. Applied identically to the C# server and to both standalone Linux SSH scripts (`Test-LinuxInstallPathDepth` renamed to `Test-LinuxInstallPathSafe`). Live-verified end-to-end against a running server and by dot-sourcing the real scripts under Windows PowerShell 5.1.
- Extended the same shape of protection to three Windows-side `Remove-Item -Recurse -Force` sinks (`Uninstall-ClientWinRM.ps1`, `Install-ClientWinRM.ps1`, `Uninstall-Client.ps1`) and wired the existing shell-injection guard onto `Deploy-ClientGpo.ps1`'s and `Install-Client.ps1`'s previously-unvalidated `InstallPath`. None of these are reachable from the dashboard today, fixed for defense in depth - "not reachable today" is exactly what stopped being true for the Linux install path once already.
- Fixed a config-save ACL race: `SaveServerConfigValues` used to write secrets (DPAPI-encrypted `WebPassword`/`Token`/`AdPassword`) into a temp file under the containing folder's inherited permissions before restricting the final file's ACL - if the atomic rename then failed, that weakly-protected temp file was left behind with real secrets in it, permanently. The temp file's ACL is now restricted before any secret content is written into it. Side effect worth knowing: this means the server process itself now needs Administrators-or-SYSTEM access to save its own configuration, on every save, not only a later one - true by default for the shipped Windows Service (always runs as LocalSystem), but running in `--console` mode from a non-elevated prompt (including a local Administrator who hasn't explicitly elevated, since UAC marks that group deny-only on a filtered token) will now fail to persist configuration where it previously happened to succeed by way of the same gap this fix closes.
- Fixed admin password rotation to be atomic: `ChangeAdminPassword` used to mutate the live username/password and only then try to persist it, so a failed save left the password changed in memory (silently reverting on restart, since disk kept the old value) while every existing session stayed valid, since session invalidation ran even later and was never reached. It now persists first; a save failure leaves the password and every session exactly as they were before the attempt.

### Breaking

- A Linux install path outside `/opt/` (e.g. `/home/svc/wil`) was accepted by every version through v0.54.6 as long as it had two path segments. It is rejected as of this version. If `LinuxDefaultInstallPath` or a client's own install path is not under `/opt/`, every install, update, uninstall, and scheduled push against that client will now fail with a validation error - re-point the setting under `/opt/` and reinstall affected Linux clients.

188 self-tests (was 185), full Pester suite green under Windows PowerShell 5.1.

## [0.54.6]

### Security

- The two standalone Linux SSH scripts (`Install-ClientDebianSSH.ps1`, `Uninstall-ClientDebianSSH.ps1`) had no equivalent to `IsValidLinuxInstallPath`'s "at least two path segments" check - only `Test-PosixShellSafe` (shell metacharacters/whitespace). Both scripts are directly runnable on their own per README.md's Quick Start, independent of the C# server entirely, so v0.54.3/v0.54.5's fixes did not protect a direct invocation with e.g. `-InstallPath /etc` - it would still reach `Uninstall-ClientDebianSSH.ps1`'s `rm -rf $InstallPath`. Added a matching `Test-LinuxInstallPathDepth` to both scripts, wired into every function that consumes an install path (`New-SystemdUnitFiles`, `New-SystemdStatusUnitFiles`, the install loop, `Get-LinuxUninstallCommand`).
- Caught along the way: the first version of that new check used `.Count` on an unwrapped pipeline result, which throws `"The property 'Count' cannot be found on this object"` for any single-segment path under Windows PowerShell 5.1 (PS7+ wraps scalars with a `Count` property; 5.1 does not) - the exploit path (`/etc`) was rejected, but for the wrong reason, and a bare `Should -Throw` Pester assertion would have accepted that as a false-positive pass. Fixed by forcing the pipeline result into an array with `@(...)`; tests now assert on the actual error message, not just that something threw.

## [0.54.5]

### Security

- **v0.54.3's fix for the `rm -rf`-via-install-path issue was incomplete.** `IsValidLinuxInstallPath` (the "at least two path segments" check added in 0.54.3) was only wired into the `POST /api/v1/server/settings` handler, which guards the Settings-saved *default* path. It was never called from `TryValidateLinuxPushValues` - the shared validator actually used by every SSH install, uninstall, and update push (`POST /api/v1/client-install`/`-uninstall`, and the scheduled Linux update push). A request that supplies `installPath` directly in its own body (the dashboard UI stopped offering this field in v0.54.0, but the server always accepted it) - e.g. `"installPath": "/etc"` - had no shell metacharacter and no whitespace, so `ValidatePosixShellSafe` let it straight through into a remote `rm -rf $InstallPath` on the target host, unaffected by v0.54.3's fix. `TryValidateLinuxPushValues` now also calls `IsValidLinuxInstallPath`, closing the actual point of use rather than only the Settings-save path.
- The same gap existed in `POST /api/v1/linux-client-package/configure` (Deploy > Package's Linux tab) - a bare top-level `installPath` there doesn't reach an automatic `rm -rf` (the generated `install.sh` only ever `mkdir -p`/`cp`s, fully quoted), but it does get saved to `linux-package-settings.json`, which the scheduled update push reads back into the now-fixed `TryValidateLinuxPushValues` - fixed at this entry point too, for defense in depth.
- **v0.54.2 and v0.54.4's own GitHub release notes are being corrected** to point here instead - v0.54.4 was published as "the fix" but did not actually close this class of the bug, only the Settings-fallback instance of it.

## [0.54.4]

### Changed

- Deploy > Actions (Linux/mixed modes) now shows the effective install/uninstall path as a read-only hint, sourced live from Settings > Linux > Install defaults - the field itself was removed in v0.54.0, but nothing on this page told an operator what path an uninstall would actually target. Still can't tell if a specific client was installed under a different path than the current setting (the server has no per-client record of that), so the hint says so.

### Fixed

- Added self-tests for `SendDashboardImage` (added in v0.54.0, previously untested): a missing file returns 404, and a present file's response carries the same security headers as every other response.

## [0.54.3]

### Security

- A security review of v0.54.0-0.54.2 (requested after the fact, since those commits skipped this project's usual review gate) found that removing Deploy > Actions' "Install path" field made an under-validated Settings value reachable by every SSH-based install/uninstall: `linuxDefaultInstallPath` was only checked for "non-empty, starts with /" because Deploy > Actions previously always sent its own hardcoded override, so this fallback was never actually exercised. A Settings value like `/usr` or `/etc` passed that check straight into a remote `rm -rf $InstallPath` run against every managed Linux host. Now requires at least two path segments (`/opt/foo`, not a bare `/usr`).
- Separately, `ValidatePosixShellSafe`/`Test-PosixShellSafe` (the shell-injection guard used for `serverUrl`/`token`/`installPath`/host fields across the server and both Linux SSH scripts) didn't reject spaces or tabs. None of the remote command strings these values get interpolated into quote the variable, so a value like `/opt/wil /usr` had no character the old check forbade, and would have word-split into two arguments on the remote shell (`rm -rf /opt/wil /usr`). This affected both scripts (`Install-ClientDebianSSH.ps1`, `Uninstall-ClientDebianSSH.ps1`) and every field validated the same way, not just the install path.

## [0.54.2]

### Fixed

- The dashboard login page still embedded the old (second-generation) logo - a separate base64 copy baked directly into the server's `LoginPageHtml`, not read from `docs/images/logo.png`. Regenerated from the current corrected logo, re-encoded as JPEG instead of PNG (this artwork's chip-texture/gradient detail made an equivalent-quality PNG embed ~10x larger) to keep the unauthenticated login page's response size in the same range as before (13.5KB -> 26KB, not the 140KB+ a naive PNG re-embed would have cost every unauthenticated request).

## [0.54.1]

### Fixed

- Removed the All/Windows/Linux OS filter pill from Deploy > Updates (added in v0.44.0). It lives in the shared global topbar, which sits above Deploy's own Actions/Updates/Package subtab strip - several sections above the merged updates table it actually filtered - and was reported as a visually disconnected artifact. Deploy > Updates now always shows every outdated client from both platforms, unfiltered; the same filter pill is unaffected on Clients/Hardware, where it sits directly above the one table it governs.

## [0.54.0]

### Changed

- Replaced the project logo (`docs/images/logo.png`, and a new cropped `server/dashboard/brand-mark.png`) with a corrected transparent-background version; the dashboard header icon is now that image instead of a hand-drawn inline SVG.
- Restructured Deploy > Actions: WinRM and SSH credential sources are now stacked in a single column, with their Manual-mode fields appearing directly beneath the matching dropdown instead of scattered across the grid; Interval/Status check interval/Preferred subnet are grouped together; Force reinstall/Add to TrustedHosts/host-key checkboxes moved to the bottom of the form. The previously chaotic layout was caused by hidden conditional fields being fully removed from a flat 2-column CSS grid, which shifted every later field whenever a dropdown toggled.
- Removed the "Install path" field from Deploy > Actions - the server already falls back to the configured default install path when the field is omitted from the request, so the client-side override served no purpose there (the separate Settings > Linux and Package-tab install-path fields are unaffected).

## [0.53.0]

### Added

- Session-based dashboard login: the browser's native Basic Auth prompt (which cached credentials unreliably across browsers, making "Log out" work inconsistently) is replaced by a small embedded login page and a real server-side session (`wil_session` cookie, configurable lifetime under Settings > Admin password, default 12 hours). Logging out now genuinely invalidates the session on the server, not just this browser's copy. Classic Basic Auth (`curl -u user:pass`) continues to work unchanged for scripts and automation - only the dashboard's own sign-in experience changed.

### Security

- Rotating the admin password now also invalidates every active session - previously only Basic Auth credentials were affected, so a stolen session cookie would have survived a password rotation. The new login endpoint shares the same per-IP lockout as Basic Auth and is gated by the same CSRF/Content-Type checks as every other state-changing endpoint.

## [0.52.3]

### Changed

- Replaced the project logo again with a version that has a transparent background, and enlarged it on the dashboard login page (previously too small, sat on an opaque white background patch).

## [0.52.2]

### Changed

- Replaced the project logo (`docs/images/logo.png`, previously `logo.svg`) used by both READMEs.

## [0.52.1]

### Fixed

- Docs drift: `docs/parameters-reference.md` was missing 12 real server-config.json settings (HSTS, login lockout, ingestion-rejection log retention, several AD/Linux fields), and `docs/api-reference.md` was missing 4 Linux install-default fields from its settings endpoint documentation. Fixed 4 stale "Settings > General" references and 2 stale "Client updates page" references across `docs/threat-model.md`/`docs/parameters-reference.md`/`docs/api-reference.md` (the Settings tab was split into Server/Windows/Linux sub-tabs a while back; these were never updated), including one quoted API error string that no longer matched the actual runtime text. Also corrected a stale code comment (wrong Settings sub-tab named) and an overstated "enforced continuously" claim about the ingestion-rejection log's retention. No behavior change.

## [0.52.0]

### Added

- Ingestion Token indicator: when a client's last-known source IP shows up in a recently rejected (missing- or wrong-token) request, the Clients table now shows a "TOKEN MISSING"/"TOKEN MISMATCH" badge next to that client's version. Correlation is by source IP against the client's most recent successful report - a best-effort heuristic, not a guarantee (a client behind a shared NAT/VPN egress, or one whose IP just changed, may not correlate correctly in either direction). A new top-level "Logging" section lists every rejected ingestion attempt (time, source IP, best-effort reverse-DNS hostname, endpoint, reason, matched client), backed by a new `GET /api/v1/server/ingestion-rejections` endpoint and a disk-persisted, dual-capped (age + entry count) log, configurable under Settings > Server > Ingestion Token.

### Security

- The rejection log's write cost is amortized rather than rewriting the full file on every single rejection once at capacity, and its disk I/O (both on write and at server startup) is wrapped so a failure there degrades gracefully instead of turning an expected 401 into a 500 or aborting startup. Background reverse-DNS lookups on rejected requests' source IPs are capped in-flight so a burst of first-seen addresses cannot starve the server's request-handling thread pool.

## Client 0.2.2

Client-only fix, no server/dashboard change - see the versioning note above for why this has its own version line instead of a `[X.Y.Z]` heading.

### Fixed

- Windows client: Office 2010 activation was still never detected despite the v0.40.3/client-0.2.1 fix - that fix queried the wrong WMI location entirely (`root\Microsoft\OfficeSoftwareProtectionPlatform`, a namespace that does not exist on a real Office 2010 install) and silently swallowed the resulting exception, always falling through to "not activated." Live-diagnosed against a real Office 2010 (VOLUME_KMSCLIENT) host: the `OfficeSoftwareProtectionProduct` class actually lives directly in `root\cimv2`, the same namespace already used for the Windows/Office 2013+ query - confirmed via `Get-CimClass`/`Get-CimInstance` showing the real class and its populated `PartialProductKey`/`LicenseStatus` fields. Now queries the correct namespace.

## [0.51.2]

### Fixed

- Clients table's Office/OS columns sorted by product name only, completely ignoring the version - rows with the same name but different versions landed in an arbitrary (pre-sort) order relative to each other, and different-year Office editions (e.g. 2010 "профессиональный плюс" vs "стандартный") didn't sort adjacently since their localized names diverge alphabetically. Both columns now sort by version first (numerically, not lexicographically - a naive string comparison would put "16.0.14334.20570" before "16.0.4266.1001"), then by name as a tie-breaker.

## [0.51.1]

### Fixed

- Deploy > Updates' "WinRM credential source" dropdown sat outside the field grid that its own "Client update username"/"Client update password" siblings live in (a bare `.pkg-token-field` label with no `.pkg-grid` ancestor never gets `display: grid` - the same root cause already fixed elsewhere on this page for the credential fields themselves, just missed for this one dropdown), overlapping the fields next to it in Manual mode. Moved into the existing grid alongside its siblings.
- The two "Trust new host keys automatically"/"I understand this accepts..." checkboxes on the same page (SSH credentials) had the identical root cause on `.check-label` (rendered at 20px instead of the intended 40px, un-centered) - found during a holistic sweep for every other instance of this bug pattern on the page, not reported directly. Fixed the same way.

## [0.51.0]

Closes the "no HSTS header" finding logged during the v0.48.0 security audit.

### Security

- `Strict-Transport-Security` (HSTS) is now available, off by default (`HstsEnabled`). When enabled via Settings > Server > HTTPS, it's added only to responses actually served over the HTTPS listener - never plain HTTP, and never unconditionally regardless of the setting. `HstsMaxAgeHours` (default 24, configurable 1-8760) deliberately does not default to the commonly-recommended one-year value: a browser that has cached the policy will refuse plain HTTP to this host for the full max-age even if HTTPS is later disabled (e.g. a certificate emergency), so operators should start with a short value and only extend it once HTTPS has proven stable.

## [0.50.0]

Closes the "no rate limiting on Basic Auth" finding logged during the v0.48.0 security audit.

### Security

- Failed Basic Auth attempts are now rate-limited per source IP: after `LoginLockoutThreshold` (default 10) wrong-credential attempts from the same IP within `LoginLockoutWindowMinutes` (default 15), that IP gets `429 Too Many Requests` with `Retry-After: <seconds>` for `LoginLockoutDurationMinutes` (default 15) - including on a subsequent *correct*-password attempt. A request with no `Authorization` header at all (a browser's normal first request) never counts as a failed attempt. Tracked per source IP, not account-wide, so one attacker cannot lock out the legitimate admin. Configurable via Settings > Admin password > Login lockout, or disabled entirely with a threshold of `0`.

## [0.49.0]

### Added

- The Dashboard's Windows activated, Office activated, and Stale tiles are now clickable (and keyboard-activatable). Clicking one jumps to Clients pre-filtered/pre-sorted so whatever the tile promised is what's on top: Stale sorts all clients by Last collected ascending; the two activation tiles filter to Windows only and sort by their respective activation state, not-activated first.
- Windows activated and Office activated turn green once their count equals the total Windows client count (and the fleet isn't empty).

## [0.48.0]

Closes the CSRF finding left open since Phase 3's security review, plus a follow-up security sweep.

### Security

- Every state-changing route (POST/PUT/DELETE, except the two device-ingestion endpoints) now rejects a request whose `Origin`/`Referer` header is present but doesn't match the server's own `Host`, and rejects any request with a body unless `Content-Type: application/json` is set. Closes both the classic HTML-form CSRF vector and the `enctype="text/plain"` JSON-smuggling variant. Both checks are skipped when the corresponding header is absent, so direct API automation (curl, the `docs/api-reference.md` examples) is unaffected.
- Added `Referrer-Policy: same-origin` and a restrictive `Permissions-Policy` to every response, including the `401 Unauthorized` response, which previously carried no security headers at all.

### Fixed

- `SendUnauthorized` (the 401 response) never sent `X-Content-Type-Options`, `X-Frame-Options`, or the Content-Security-Policy either, pre-dating this change - now consistent with every other response.

## [0.47.0]

### Changed

- Every paginated table (Clients, Software, Hardware's CPU/Disk/RAM breakdowns, Linux Services, Deploy > Updates) now shows clickable page-number buttons instead of a plain "Page N of M" label, letting you jump straight to any page instead of clicking Prev/Next repeatedly. Large page counts collapse to a windowed view (e.g. `1 … 9 10 11 … 20`) instead of listing every page.

## [0.46.0]

### Changed

- The top nav's "Manage" dropdown is gone. Settings is now a standalone top-level button, matching Dashboard. Deploy's own button moved out of "Manage" alongside it and is now labeled "Install" - the underlying view/route/id are unchanged (`state.view === 'deploy'`, `#deploy-*` hashes, `deployTab`), this is a visible label change only.

## [0.45.1]

### Fixed

- Three live-reported layout overlaps from `[0.45.0]`'s new HTML: Settings > Windows' page-level Save button touched the new "Windows Client update credentials" heading with zero gap (same crowding bug already fixed once for the Linux equivalent, not yet extended to the new Windows sibling); Deploy > Updates' "Windows push status"/"Linux push status" headings sat flush against the button/status box above them, since they're the only `.settings-block-title` headings in the app not wrapped in their own `.settings-block` (the usual source of that spacing).

## [0.45.0]

Follow-up from live troubleshooting of a real WinRM push failure right after `[0.44.0]` shipped.

### Changed

- "Windows Client update credentials" moved from an embedded Save/Delete pair on Deploy > Updates to a new dedicated block in Settings > Windows, mirroring the existing "Linux Client update credentials" block in Settings > Linux. Deploy > Updates' WinRM credential fields are now purely for choosing Global vs typing a genuine one-off Manual override - the fields are no longer dual-purpose, and there's no save action on that page any more (matching Deploy > Actions, which never had one). This closes a real UX trap: Save cleared the fields it had just read, so clicking "Update selected" right after "Save" without retyping anything silently sent blank credentials for that push.
- The Manual-mode WinRM password field on Deploy > Updates no longer shows "leave blank to keep the current one" - that placeholder was never true for a one-off override (it sends exactly what's typed, blank included, with no fallback to any saved value).

### Fixed

- Every Force Windows/Force Linux client install or update job's Output column showed the literal word "Unknown" instead of the real PowerShell/SSH output or error text, regardless of whether the job succeeded or failed - `RunUnifiedInstallTarget` copied status/message/exitCode onto the per-target result but never copied `output`/`error`, and the dashboard only renders those two fields from the top-level result (the attempts sub-table where they were present is hidden unless a target had more than one attempt, which Force modes never do). Pre-existing since `[0.42.0]`, only noticed now while live-troubleshooting a real push failure.

## [0.44.0]

Phase 4 of the Deploy > Actions/Updates unification effort (see `docs/superpowers/specs/2026-08-17-deploy-actions-updates-unification-design.md`) - the spec's rollout plan is now fully shipped end to end. Deploy > Updates' separate Windows and Linux tabs are now one cross-platform table.

### Changed

- Deploy > Updates is now a single table for both platforms (Computer, Domain - `—` for Linux, Current version, Available version, Last collected), with the same All/Windows/Linux OS filter pill and pagination already used by Clients/Hardware, plus sorting on every column except Available version (a Windows row can show two version numbers at once, so it has no single comparable value).
- WinRM/SSH credential-source selection on Deploy > Updates now uses the same Global/Manual(/SSH key) dropdowns Deploy > Actions already uses, replacing the old checkbox (WinRM) and differently-shaped 3-way select (SSH). The WinRM "Save" button is now only reachable in Manual mode - previously it stayed visible next to hidden, blank fields in Global mode, and clicking it would silently overwrite the saved account with a blank username. "Delete saved credentials" stays available in either mode, since it never sends the field values.
- A single "Update selected" button now covers both platforms. Checking a mix of Windows and Linux rows and clicking it automatically fires two independent pushes against the existing `/api/v1/client-install` endpoint - no new server route, no client/platform detection, since each row's platform is already known from which list it came from.
- The two Schedule panels (Windows/Linux) were deliberately kept separate, side by side - their backend timers, config, and credential-fallback behavior are genuinely independent, not merely a UI split.
- Server-side, the two comments in `StartClientAction` claiming the legacy `useSavedCredentials`/`useAdCredentials`/`sshAuthMode: "ad"|"credentials"` shapes were "still sent by Deploy > Updates' push" no longer describe reality - Updates' own push now sends `winRmAuthMode`/`sshAuthMode` like Deploy > Actions does. Both shapes still work unchanged, now purely for backward compatibility with anything that scripted the old payload directly. `docs/api-reference.md` updated to match.

### Fixed

- A batch push completing every outdated row on the currently-visible page, while a later page still had outdated entries, previously showed a false "every reporting client is up to date" - the incremental-prune logic only ever checked the current page's DOM. It now removes completed targets from the underlying data and re-renders through the normal table pipeline, so pagination, sorting, the OS filter, and the outdated count all stay correct.

## [0.43.1]

Closed 6 findings from Phase 3's final and dedicated security reviews before starting Phase 4.

### Fixed

- A running install/uninstall job's `GET /api/v1/client-install/{jobId}` could occasionally throw or return corrupted JSON, since the response was serialized after releasing the lock that guards the same job's `Results` list against concurrent writes from the still-running job. Now serialized entirely under the lock.
- The orphaned `_linux-client-install-jobs` directory (superseded by unified job storage in `[0.42.0]`, but never cleaned up) is now removed once at server startup, instead of persisting indefinitely past its own configured retention.

### Security

- **Auto mode no longer accepts "Trust new host keys automatically."** Combined with Auto's per-target protocol detection, this could bulk-auto-trust an SSH host key for a target the operator never deliberately identified as a Linux host - it just happened to answer on port 22 - widening the exposure of the saved/AD Linux credential versus explicitly selecting Force Linux first. The combination is now rejected with a clear error pointing at Force Linux instead.
- `ResolveAttemptOrder` now fails closed (no attempt) on an unrecognized `mode` value instead of silently defaulting to Auto-style dual-protocol probing.
- Deploy > Actions' submit no longer sends a typed WinRM/SSH credential left over from an earlier mode or credential-source selection when the current mode makes it irrelevant - the server already discarded it, but there was no reason to put it on the wire.

## [0.43.0]

Deploy > Actions credential UX refinement, requested after live use of the merged form shipped in `[0.42.0]`.

### Changed

- Deploy > Actions' WinRM and SSH credential-source fields now use matching Global/Manual dropdowns, replacing the old Windows-only "Use global AD settings" checkbox and the differently-shaped Linux 3-way select. **Global** tries the saved account (Settings > Windows/Linux > Client update credentials) first, then AD (service identity or a saved AD account) as a fallback; WinRM's Global degrades to the server's own identity if nothing resolves (not an error), SSH's Global has no such fallback (no anonymous SSH) and returns a clear error instead. **Manual** shows typed username/password fields as before.
- The Server URL and Ingestion Token fields are gone from Deploy > Actions - both are now filled automatically and silently (the browser's own origin for the URL, the server's live token) rather than shown as editable inputs that in practice never needed to change.
- Server-side, `/api/v1/client-install`/`/api/v1/client-uninstall` accept new `winRmAuthMode` (`"global"`/`"manual"`) and extended `sshAuthMode` (`"global"`/`"manual"`, alongside the existing `"key"`) values. The older `useSavedCredentials`/`useAdCredentials` and `sshAuthMode: "ad"|"credentials"` shapes still work unchanged - Deploy > Updates' own two "Update selected" push buttons still use them and were not touched by this change.

### Fixed

- A target that resolves to SSH (Force Linux, or Auto mode falling back to SSH) now gets the correct Linux-shaped ingestion URL (`.../api/v1/linux/inventory`) automatically - previously, since the Server URL field always defaulted to the Windows shape and an admin had no reason to notice or edit it for a mixed-mode push, an SSH install could silently point the new client at the wrong endpoint unless the admin happened to type the Linux URL by hand.
- `docs/api-reference.md`'s client-install/uninstall documentation, left describing only the old payload shape after `[0.42.0]`, now documents the new fields and the SSH URL rewrite above.

## [0.42.0]

Phase 3 of the Deploy > Actions/Updates unification effort (see `docs/superpowers/specs/2026-08-17-deploy-actions-updates-unification-design.md`) - Deploy > Actions' separate Windows and Linux install/uninstall forms are now one mode-aware form, and Phase 2's Auto-detect building blocks are wired in for the first time.

### Changed

- Deploy > Actions is now a single form for both platforms, with a Detection mode selector: **Auto** (probes WinRM port 5985 and SSH port 22, tries WinRM first if both respond, falls back to SSH only if the WinRM attempt itself fails), **Force Windows** (WinRM only, no probing), **Force Linux** (SSH only, no probing). Credential fields show contextually per mode. A per-target result can now show more than one protocol attempt, displayed as a collapsible row when it does.
- "Load all PC from AD" / "Load PC without client from AD" are no longer Windows-only - available in every mode, since a domain-joined Linux host can also be an AD computer object. This also fixed a real bug: the "missing" filter previously only ever checked Windows clients, so a Linux host that already had a reporting client could still show up as "missing."
- The server-side `InstallJob`/`StartClientAction`/`RunClientActionJob` (Windows) and `LinuxInstallJob`/`StartLinuxClientAction`/`RunLinuxClientActionJob` (Linux) are unified into one job class, one dispatcher, and one endpoint pair.

### Removed

- **Breaking API change:** `POST /api/v1/linux-client-install` and `POST /api/v1/linux-client-uninstall` no longer exist. `POST /api/v1/client-install`/`POST /api/v1/client-uninstall` now serve both platforms and require a new `mode` field (`"auto"` / `"force-windows"` / `"force-linux"`). Any external automation calling the old Linux endpoints, or the Windows endpoints without a `mode` field, needs updating. `docs/api-reference.md` still describes the old shape pending a docs pass.

### Fixed

- Deploy > Actions' mobile (sub-480px) layout never actually collapsed its right-hand field column to a single line, despite the media query text reading correctly - a CSS specificity tie the intended reset rule could never win.
- The merged "Saved client action logs" table's operator-identity column was blank for every Linux job (only ever read the WinRM username field).
- A pre-existing UI defect surfaced by this merge: two independent field-visibility functions (one for Install/Uninstall, one for the new Detection mode) wrote to overlapping element sets, so whichever ran last silently clobbered the other's decision - visible as the SSH host-key-risk checkbox showing on a fresh page load, and one combination could leave the submit button permanently disabled. Consolidated into one function.
- The "Trust and retry" host-key control could render on Deploy > Updates' Linux panel too (after the HTML merge collapsed two status boxes into one shared ID) - clicking it there would have resubmitted Deploy > Actions' own field values instead of the credentials the Updates push actually used. Re-scoped to the Actions panel only.

### Known characteristic

- Auto mode requires valid WinRM **and** SSH credentials to be resolvable before a job starts, even if every target in the batch turns out to be one platform only. A deployment with no Linux credentials saved (Settings > Linux) will get a validation error on Auto mode until Linux credentials or an SSH key are configured, or Force Windows is selected instead.

## [0.41.1]

Phase 2 of the Deploy > Actions/Updates unification effort (see `docs/superpowers/specs/2026-08-17-deploy-actions-updates-unification-design.md`) - internal-only, no reachable behavior change.

### Added

- Server-side building blocks for a future Auto-detect install mode (`TryConnect`, `DecideAutoDetectProtocols`, `BuildAttemptResult`) - not wired into any endpoint yet, nothing in the dashboard calls this code. Phase 3 will connect it to a unified Deploy > Actions form.

## [0.41.0]

Phase 1 of a larger Deploy > Actions/Updates unification effort (see `docs/superpowers/specs/2026-08-17-deploy-actions-updates-unification-design.md`) - later phases will add auto-detected mixed Windows/Linux install targets and a unified Updates table; this phase lays the Settings groundwork they need.

### Changed

- Settings' "General" tab (9 sections crammed onto one page, one shared Save button covering all of them) is now three separate tabs - **Server** (Inventory, Network, HTTPS, Ingestion Token, Diagnostics), **Windows** (Active Directory), **Linux** (Linux client targeting, Linux Client update credentials, SSH key, plus the new Install defaults section below) - each with its own independent Save. Settings' tab strip is now Server / Windows / Linux / Certificate / Admin password (was General / Certificate / Admin password). Old `#settings`/`#general` links still land on the Server tab.

### Added

- New Settings > Linux > Install defaults section: Interval (hours), Status check interval (minutes), and Install path are now configurable server settings, replacing hardcoded values in the Linux install code path. Deploy > Actions' Linux install form still always sends its own values today, so these currently apply only to a request that omits them - a future automated install flow (part of a later phase) is what will actually exercise this.

### Fixed

- Every "Settings > General" reference left over from the tab split - across the dashboard, the server's own error messages, and the install wizard/installer - now names the tab that actually holds the field, instead of a retired tab name (some previously pointed at the wrong tab entirely, e.g. an Active Directory error directing an admin to "General" when the field moved to "Windows").

## [0.40.5]

### Changed

- Fleet's tables (Clients, Software, Services, Hardware, Licenses, install-job results) now use the same rounded-corner glow-shadow card treatment as the rest of the redesigned dashboard, replacing the old flat 1px border - the one remaining piece of pre-redesign chrome on Fleet's list pages. Table row/header styling itself is unchanged.

### Fixed

- Raised dark-mode divider contrast on `.topnav` (the top navigation bar) from ~1.5:1 to ~3.3:1, same fix as 0.40.3's `.settings-block`/`.subtab-strip` and 0.40.4's `.updates-top-row` - this divider was missed in both earlier passes.
- The manual host-key fingerprint field (Linux Client Actions, shown when a host key needs trusting) lost its typed value and cursor position if a poll tick fired while a user was mid-typing - same root cause as 0.40.3's install-job-log scroll reset (the status box is fully re-rendered every 3s), now fixed the same way: captured before the re-render, restored after.

## [0.40.4]

### Fixed

- Deploy > Package's Linux Server URL field (added in 0.40.3) was being silently blanked back to empty every time the Package page loaded, because the page's own status loader unconditionally overwrote it with the server's saved value or `''` if nothing was saved yet - undoing the auto-fill for exactly the fresh-install case it exists for. Now only overwrites the field when a saved value actually exists, matching the equivalent Windows field's existing guard.
- The dark-mode divider contrast fix from 0.40.3 (`.settings-block`/`.subtab-strip`) missed the actual divider on both Client updates pages: pairing "WinRM credentials"/"Schedule" (Windows) and "Authentication"/"Linux client targeting"/"Schedule" (Linux) side by side moves each page's only section divider onto their shared `.updates-top-row` wrapper, which was still using the low-contrast `--line` token. Now uses the same `--divider-strong` token as the two rules it was meant to match.

## [0.40.3]

### Added

- The software list inside a client's expanded detail row (Clients table) can now be sorted by Name, Version, Publisher, or Install date, matching the click-header-to-sort convention already used everywhere else in the dashboard.

### Fixed

- Windows client: activation detection never recognized Office 2010 - it only queried the WMI namespace Windows itself and Office 2013+/365 use (`SoftwareLicensingProduct`), not the separate, older namespace Office 2010 registers its activation state in (`root\Microsoft\OfficeSoftwareProtectionPlatform`). Now checks both. Client version bumped to `0.2.1` for this detection change. **Not yet verified against a real Office 2010 host** - the legacy WMI class's exact column set is assumed to match `SoftwareLicensingProduct`'s (`PartialProductKey`, `LicenseStatus`); if that assumption is wrong the query fails silently (caught, treated as "not activated," same symptom as the bug this is meant to fix) rather than erroring visibly.
- The live install-job log (Deploy > Actions/Updates, while a job is running) kept jumping back to the top every 3 seconds, making it unreadable with many targets - the underlying status box is fully re-rendered on every poll tick, which was silently resetting its scroll position. The current scroll position is now preserved across re-renders.
- Windows Client updates now pairs "WinRM credentials" and "Schedule" side by side, matching the layout Linux Client updates already used for its equivalent fields.
- Deploy > Package's Server URL fields (Windows and Linux) now auto-fill from the server's own current URL, matching Deploy > Actions - previously they showed only placeholder example text.
- Raised dark-mode divider contrast on `.settings-block` and `.subtab-strip` (Deploy/Settings section dividers, the Deploy/Manage tab strip) from ~1.5-2:1 to 3.3-4.5:1, clearing the WCAG 1.4.11 floor for UI-component contrast - both were nearly invisible against the Ocean Blue dark background.
- Removed the Dashboard's "Top software" chart - the "OS versions" chart on the same card already covers the cross-platform breakdown this was meant to show, so the two were redundant.
- Fleet's Software and Services pages now show a one-line subtitle clarifying what they contain (installed packages / running systemd services) and that, unlike Clients and Hardware, they're single-platform views with no OS filter.

## [0.40.2]

### Fixed

- The Clients table's Windows/Office activation dots (the two small circles in the Activation column) sat visibly out of alignment with each other whenever their on/off states differed - a "checked" dot and an "off" dot side by side could be ~4-5px apart vertically. Root cause: `.status-dot` is `display: inline-flex` with no explicit `vertical-align`, so its default `baseline` alignment was computed from each dot's own content (an SVG checkmark for "on" vs an empty `::after` dash for "off"), which differ. Fixed by setting `vertical-align: middle` so alignment no longer depends on content.

## [0.40.1]

### Fixed

- The Client Package ZIP download (`BuildZip`) stamped every entry with a fixed placeholder date (2017-01-01) instead of the actual generation time. Entries now carry the real current date/time, encoded in the MS-DOS format ZIP requires.

## [0.40.0]

### Changed

- Redesigned the dashboard around a "Bold Card System": new light/dark design tokens, glowing card borders (`card-glow`), a hero-tile treatment (`card-hero`) for the dashboard's lead metric, and icon chips on stat tiles. The dark theme's base moved to an "Ocean Blue" background family, retuned for WCAG AA (4.5:1) text contrast; the light-mode accent gradient was also retuned to clear 4.5:1 for small text.
- Replaced the vertical sidebar with a horizontal dropdown nav bar, and consolidated Deploy and Settings navigation into a single view+subview state model with a tab-strip UI. The Fleet dropdown now labels its per-platform pages "Software (Windows)" / "Services (Linux)" to disambiguate them.
- Unified the separate Windows/Linux Clients tables, their CSV exports, the Hardware page, and the "Saved client action logs" table behind one OS filter component, replacing duplicate per-platform pages and tables.
- The Clients dashboard tile is now the gradient hero tile (previously Windows activated).

### Added

- Dropdown menus (Fleet, Manage) support keyboard navigation: Escape closes and returns focus to the trigger, Arrow Up/Down move between items with wrap-around.
- Windows Client actions gained an "Ingestion token" override field, matching the Linux form and its existing server-side resolution (blank means use the server's current token).

### Fixed

- Client platform (Windows vs Linux) is now stamped authoritatively at load time instead of inferred from a client-reported `computerName` field, closing a gap where a malformed or malicious client record could misrepresent its own platform and be routed/displayed incorrectly.

## [0.39.9]

### Changed

- `Build-LinuxClient.ps1` now passes `-s -w` to `go build`, stripping the symbol table and DWARF debug info from the committed Linux client binary (`linux-client/prebuilt/wil-linux-client`) - it ships to production managed hosts, not a dev machine, so there is no debugger attaching to it there. Shrinks the binary from ~9.1 MB to ~6.3 MB with no functional effect (panics still print a message and exit code, just without a source-mapped stack trace).

## [0.39.8]

### Fixed

- Re-running `Install-Server.ps1` with no parameters at all (`Install-Wizard.ps1`'s "Just refresh" option) silently re-checked "Use service account identity" even when an admin had deliberately unchecked it and configured explicit AD credentials - the flag was always derived from whether the saved `AdUsername` happened to be non-empty, which doesn't hold when AD sync itself is off (a state where the dashboard's own validation allows a saved `AdUseServiceIdentity=false` with a blank username). The installer now prefers the saved `AdUseServiceIdentity` value directly whenever this run isn't actively passing `-AdUsername`, only falling back to the old derivation for a fresh install with no saved config yet.
- A Russian word had accidentally been quoted verbatim inside an English source comment (`styles.css`); translated to English.

## [0.39.7]

### Changed

- Removed real infrastructure details that had leaked into example/placeholder text: the Organizational Units field showed a real AD OU path (city/region/org identifiers), and several IPv4 examples (Client actions' Targets field, the three Preferred subnet fields, two code comments, and a validation error message) used one specific real subnet. Targets now uses the IANA documentation range (192.0.2.0/24, RFC 5737), matching the existing Windows Client actions field; the OU example and the CIDR examples match this project's other existing generic examples.

## [0.39.6]

### Changed

- Linux Client updates' Authentication/Linux client targeting/Schedule blocks are now laid out side by side in one row instead of stacked - each is a narrow (max ~420px) block, so three fit comfortably on any normal desktop width, and stacking them was pushing the actual outdated-clients table below the fold. Wraps to stacked automatically on a narrow viewport.

## [0.39.5]

### Fixed

- "Private key file" (Settings > General > SSH key) was 957px wide on a 1920px screen - the only field in its row, it fell into the base `.pkg-grid` template's first column, sized as a 2fr share meant for a URL field. Given its own `.pkg-grid-ssh-key` modifier, capped at 420px like every other standalone field.
- Client actions: "Interval (hours)" and "Status check interval (minutes)" are now paired in one row, and "Install path"/"Preferred subnet (CIDR)" in another - previously each was paired with an unrelated neighbor by coincidence of field order. Removed the redundant hint paragraph under Preferred subnet on this page (Client updates and Settings already explain it).
- Client actions: "Authentication" rendered at 104px tall (2.5x a normal field) because it shared a grid row with the old, taller Preferred-subnet block (input + button + a 2-line hint). Reordering fields (Authentication now follows Ingestion token) removed the shared row entirely, fixing the height at its root rather than patching the symptom.
- Client updates: the Authentication/Linux client targeting/Schedule hint paragraphs were long enough that the outdated-clients table needed scrolling to reach. Shortened or removed each (the field labels already carry the necessary context), keeping the block order (Authentication -> Linux client targeting -> Schedule) that already matched what was asked.
- Linux Clients' per-client service table has an "Active" column header but only ever rendered anything for the inactive case (a text badge) - a confirmed-running service's cell was blank, indistinguishable from missing data. Added a positive indicator too, reusing the same on/off status-dot pattern already used for Windows/Office activation elsewhere in the dashboard (green check for active, muted dash for inactive) instead of a badge that only ever fires one way.

## [0.39.3]

### Fixed

- Reported live from a real deployment: "Linux update username"/"Linux update password" (Settings > General > Linux Client update credentials) and the new Preferred subnet field stretched to 500px+ wide on a wide monitor - their grid columns used unbounded `1fr` with no maximum, so short-content fields grew with the browser window instead of staying a sane size. Capped at 420px, the same maximum this project already uses for a standalone settings field.
- The Linux package row on the Client package page (Server URL/Ingestion token/Install path/Interval/Status check interval) has one more field than Windows package's row, but both shared a 5-column grid template sized for Windows package only - Linux package's Save/Download buttons had no 6th column to sit in and wrapped onto their own line below, while Windows package's identical-looking buttons stayed inline right after its fields. Linux package now uses its own 6-column template; Windows package's is untouched.

## [0.39.2]

### Fixed

- A `.cert-hint` hint paragraph had a top margin but no bottom margin, so it sat almost touching whatever came right after it - most visible on the Linux Client updates page's "Authentication" and new "Linux client targeting" blocks, where a hint immediately precedes a field label. Also fixed the new "Linux client targeting" field itself using `.pkg-token-field`, a class that only supplies its internal label layout inside a `.pkg-grid` ancestor - this block has none, the same known gap already worked around for the Authentication block above it (`.linux-updates-credential-field`), so it inherited no spacing at all until switched to that class too.

## [0.39.1]

### Changed

- The "Preferred subnet (CIDR)" setting (added in 0.39.0) is now also editable directly from the Linux Client updates and Linux Client actions pages, not only Settings > General - all three edit the same saved value, and saving from Client updates immediately re-resolves the outdated-clients list with it applied. Client actions' own free-text Targets field is unaffected either way - it's always used exactly as typed.

## [0.39.0]

### Added

- Settings > General gained "Linux client targeting", a preferred-subnet (CIDR) field for Client updates/actions pushes. On a host with several NICs, the target address previously defaulted to the first IPv4 the client happened to report, in whatever order the kernel enumerated interfaces - not necessarily the one reachable from this server. Confirmed live on two real Proxmox hosts: each reported a dedicated storage/cluster-network address before its real LAN address, so every scheduled update push to them failed with a connection timeout. With a preferred subnet configured, an address inside it wins regardless of its position in the report; leaving the field blank keeps the old first-address behavior unchanged.

## [0.38.0]

### Changed

- The "Linux Software" dashboard tab is now "Linux Services", matching what it has actually shown since the running-services collector replaced the package collector: `Service`/`Version`/`Installations` columns, `#linux-services` URL hash (no redirect from the old `#linux-software` hash - internal admin tool, not treated as a stable public link), `linux-services-<date>.csv` export filename.

### Added

- The Linux Services grouped view now marks a computer `INACTIVE` in a service's expanded computer list when that service isn't in the client's most recent status report, mirroring the badge already shown in the per-client Linux Clients detail view.

## [Linux client 0.1.5]

Server/dashboard unchanged in this release - the server version stays at 0.37.8.

### Fixed

- The 0.1.4 mount-based disk filter dropped disks that were mounted through a partition instead of directly - the common case on a traditionally partitioned server. `/sys/block` only lists whole disks (e.g. `sda`), never partitions, but a partitioned disk's mount shows up in `/proc/self/mountinfo` under its partition's own device id (e.g. `sda1`), not the disk's. The filter now also matches on any of a disk's partitions being mounted, not just the disk itself. Confirmed live on a Proxmox host: a disk with a single mounted partition (`sdc1`, mounted at `/mnt/pve/SSD`) was incorrectly excluded from the report; only a disk used directly as an LVM volume with no partition table, the original 0.1.4 test case, was reporting correctly.

## [Linux client 0.1.4]

Server/dashboard unchanged in this release - the server version stays at 0.37.7.

### Fixed

- Disk inventory collected inside an LXC container previously listed every block device visible to the host - other containers' and VMs' LVM volumes included - instead of just the container's own disk. `/sys/block` is not namespace-isolated under LXC, so it reflects the whole physical host's device list. The collector now cross-references `/proc/self/mountinfo` and only reports a device that has something genuinely mounted on it, which correctly narrows the list down to the container's own disk on LXC and has no effect on a normal bare-metal or VM host, where every disk that matters is already mounted. The one trade-off: an inserted-but-never-mounted spare disk on a bare-metal server no longer appears in the report.

## [0.37.8]

### Fixed

- A key-mode SSH push to a target running a newer OpenSSH (Debian 13, OpenSSH 10.0) that offers the `sntrup761x25519-sha512@openssh.com` key-exchange algorithm could be misreported as "host unreachable" even though the target answered fine on port 22. The Windows OpenSSH client's `ssh-keyscan` returns zero keys when it does not know a KEX algorithm the target offers, and the actual reason (`choose_kex: unsupported KEX method ...`) was being discarded from stderr. The failure message now includes that detail instead of only the generic unreachable text, while still never letting the literal substring "host key" reach it, so an unrelated failure is never misclassified as a changed host key.

## [0.37.7]

### Fixed

- CI's self-test run failed on `ApplyRestrictedKeyFileAcl`'s elevated-owner check. The check assumed that any elevated-Administrator identity can reassign a file's Owner to SYSTEM, but that specifically needs an enabled `SeRestorePrivilege`, not just Administrators membership - GitHub Actions' own build identity lacks it, and so does this project's documented least-privileged-service-account deployment mode. `ApplyRestrictedKeyFileAcl` already degrades gracefully in that case (the DACL, not the Owner field, is the real access boundary); the test now accepts either SYSTEM or Administrators as a correct outcome instead of requiring SYSTEM specifically. Never caught locally because this branch of the test only runs when elevated, and this project's own development machine was non-elevated throughout the work that added it.

## [0.37.6]

### Fixed

- SSH-key-mode Linux pushes now verify the target's host key against the fingerprint stored when the host was trusted, the same way password-mode pushes already did. Previously the server never passed the stored fingerprint in key mode and the installer script ignored it even when present, so a key-mode push would connect to whatever host answered. Windows' OpenSSH client has no fingerprint-pinning flag, so the script now fetches the keys the target presents, fingerprints them locally, and pins `ssh`/`scp` to the one that matches. A first push to a never-seen host still uses trust-on-first-use, unchanged, matching the password path.
- Installing the Linux client over SSH as a non-root user now works. The staging directory under `/tmp` was created with `sudo`, making it root-owned, so every subsequent unprivileged file copy into it failed. It is now created by the connecting user, at mode 700, and removed first if anything already exists at that path - which also closes a window where a local user on the target could pre-create or symlink the fixed `/tmp/wil-linux-client-install` path and substitute files that the install then moved into `/etc/systemd/system/`.
- The ingestion token no longer appears on the Linux client's systemd `ExecStart` line, where any local user on the managed host could read it from `/proc/<pid>/cmdline` or from the mode-644 unit file. It is delivered through a mode-600 `EnvironmentFile` at `/etc/wil-linux-client.env` instead, mirroring the fix already applied to the Windows service `ImagePath` in v0.1.0. The client reads `WIL_INGESTION_TOKEN`, falling back to `--token` for standalone runs.
- Push targets are now validated against what a hostname or IPv4 address can legally contain before they reach the command line. Scheduled update pushes derive their target from the client's own self-reported hostname, which was never checked.
- The Linux client now runs `systemctl` and `dpkg` from absolute paths. As a root systemd service it inherited a default `PATH` with the group-writable `/usr/local/bin` ahead of `/usr/bin`, so a bare command name was a local privilege-escalation route on Debian and Ubuntu.
- A failure to collect running services no longer discards the whole Linux inventory report. OS, CPU, RAM, and disk data are now sent with an empty service list, matching how every other collector in the client already degrades.
- A malformed `systemctl` response in status-ping mode is no longer reported as "no services running". The parser now distinguishes a genuine parse failure from a legitimately empty list, and a parse failure skips the ping instead of telling the server every service on the host just stopped.
- Linux service collection now batches its `dpkg` lookups into a single invocation instead of one per running service, roughly halving the process spawns on hosts with many active units, where the old fan-out could approach systemd's 90-second start timeout.
- The three inventory ingestion endpoints now reject a `null` JSON body with a 400 instead of an unauthenticated null-reference error that wrote a full stack trace to the Windows Event Log. A connection closed before its headers finished, which a bare port scan produces, now also fails cleanly instead of throwing.
- Shell-safety validation on the Linux push path and path validation in `Install-Server.ps1` now run immediately before the values are used, not at the start of the function. Both could be overwritten from a saved settings file after validation had already run. `Install-Server.ps1` also validates `LinuxClientPackagePath`, which was never on the list.
- The `_linux-ssh` directory that holds the managed SSH private key and known-hosts trust store now gets a restricted ACL (Administrators, SYSTEM, and the server's own operating identity), closing a gap where it was created with default inherited permissions. Migrating a private key from a legacy `LinuxUpdateKeyPath` still copies it to a temporary file and moves that into place before hardening the final path, the same copy-then-move-then-harden sequence the direct upload path already used.
- `server-config.json` is now created and restricted before any secret is written into it. On a first install there was a window where DPAPI-scoped credentials sat in a file with inherited permissions.
- SSH-key-mode pushes now check that the OpenSSH tools they need are present before starting, and reset `$LASTEXITCODE` before each native call. A missing `scp.exe` after a successful `ssh.exe` call previously read the earlier success code and reported a push that copied nothing as a success.
- The temporary file holding a target's password during a password-mode push is now overwritten before deletion, and a failed deletion produces a warning instead of failing silently and leaving a plaintext credential in `%TEMP%`.
- Deleting a Linux client from the dashboard now refreshes the Dashboard tiles, the merged Hardware view, and the Linux Software table immediately. Since the Dashboard/Hardware merge these all read the same data and kept counting the deleted client until the next poll.
- **Linux client version bumped to 0.1.3** (independent of the server's own version above), covering the client-side changes listed here.

## [0.37.5]

### Fixed

- `Install-Server.ps1` now rebuilds the Linux client from current source on every install/update that uses the default binary path, the same way it already does for the two Windows client executables - previously it only ever copied whatever binary already happened to sit at `build\wil-linux-client`, so a server update could silently leave the Linux client package on an old version. If the Go toolchain isn't installed, this is a soft skip with a visible warning (Go is optional - a Windows-only deployment has no reason to install it) rather than a failure; an actual build error (source doesn't compile) still aborts the install, matching how the Windows client rebuilds already behave.
- The install/update summary log now also reports "Linux client package version" alongside the existing Windows client package version lines, read from the Go binary's `.version` sidecar (the binary itself is a Linux ELF executable and can't be run on the Windows host to ask its own `--version`) - makes a version mismatch between the server and the Linux client package visible at a glance instead of only discoverable later via the dashboard.

## [0.37.4]

### Fixed

- The Licenses tab's Name/Version fields (native `<input list>`/`<datalist>` autocomplete) now always reopen their suggestion list on click, even after a value has already been picked. Chromium-based browsers refuse to reopen a datalist's dropdown once the field's value exactly matches one of its options - previously this meant an admin had to manually erase the current name before a different one could be selected. Both fields now clear on focus (forcing the browser to treat them as empty, which always shows the full list) and restore the original value on blur only if the user left the field empty without picking or typing anything else.

## [0.37.3]

### Fixed

- The Logout and theme-toggle buttons now stay pinned to the top-right corner on every dashboard view, not just Inventory views (the ones with a search bar). `.topbar-actions` used to rely on `justify-content: space-between` on its parent to stay right-aligned, but that only works with two flex children - once `#searchInput` is hidden on a non-Inventory view, `.topbar-actions` became the sole child and collapsed to the left edge instead. Fixed with `margin-left: auto` on `.topbar-actions`, which keeps it right-pinned regardless of the search box's visibility.

## [0.37.2]

### Fixed

- Reinstalling the Linux client no longer waits out its full normal cadence (up to 6 hours for a full inventory, up to 30 minutes for a status ping) before its first report. `OnBootSec=5min` in the generated systemd timers, previously assumed to give a short grace period after any `systemctl restart`, does not actually do that - it fires once, relative to real machine boot, not to the restart, so on an already-running host it never fires again. Both install paths (the Client Package ZIP-download's `install.sh` and the SSH-push `Install-ClientDebianSSH.ps1`) now also run an explicit, best-effort immediate `systemctl start` for both services right after restarting their timers, so an admin sees fresh data promptly after install/reinstall instead of waiting out the normal cadence. A failure in that immediate run doesn't fail the install job - the scheduled timers still guarantee a real report on the normal cadence regardless.
- **Linux client version bumped to 0.1.2** (independent of the server's own version above) - no client binary change, but bumped alongside this install-flow fix per explicit instruction.

## [0.37.1]

### Fixed

- The merged Hardware page's CPU grouping no longer includes core count in its grouping key. Virtualized fleets routinely allocate different vCPU counts to VMs sharing the same underlying physical/model CPU, so keying on cores fragmented "the same processor" into multiple rows (e.g. a single physical Intel N150 host showed as two or more separate entries). CPU rows now group by model name alone; core count (and clock speed, already per-computer) is shown per machine in the expanded row instead of as a group-level column.
- Fixed a Storage table row id collision: two disk groups sharing a model and size but differing on type (e.g. an SSD and an HDD variant reported under the same model/size) collided on one expand/collapse id, so expanding one row toggled the other's hidden state instead. The id now includes type, matching the table's actual grouping key.

## [0.37.0]

### Added

- The Dashboard's Clients and Stale tiles now count Windows and Linux machines together, and the Hardware card's CPU/RAM/Storage charts span both platforms. Windows activated and Office activated stay Windows-only - neither concept has a Linux equivalent.
- A new "OS versions" chart on the Dashboard's Software card, covering both platforms in one breakdown (Windows `caption`, Linux `prettyName`). The existing Top software chart is unchanged and stays Windows-only.
- Linux inventory data is now fetched on page load rather than only when a Linux tab is opened, and is refreshed by the 30-second poll while the Dashboard or Hardware view is open - so a user who lands on the Dashboard first sees the full fleet immediately.

### Changed

- "Hardware" is now a single top-level section covering both platforms, replacing the two separate Hardware entries that lived under Windows Inventory and Linux Inventory. Each configuration row lists every machine that has it, Windows and Linux together, tagged by platform in the expanded row.
- The merged Hardware tables drop the CPU "Clock" and RAM "Modules" columns: neither field exists on the Linux side, so they cannot honestly describe a row that spans both platforms. Both values are still shown, per machine, in the expanded row. Storage keeps its USB badge, now meaning "at least one machine in this group has this disk over USB".
- The three hardware CSV exports now cover both platforms and list each computer as `NAME (Platform)`; the Linux-specific hardware exports are gone along with the Linux Hardware tab. The `#linux-hardware` URL still works and lands on the merged section.

## [0.36.1]

### Fixed

- The Linux Client updates sidebar badge now populates on page load and on every 30-second poll tick, matching the existing Windows Client-updates badge behavior - previously it only ever appeared as a side effect of opening the Linux Client updates tab directly.
- Reinstalling the Linux client over an already-running install (via either the Client package ZIP-download path or Linux Client actions' SSH-push) now `systemctl restart`s both the full-inventory and status-ping timers, not just `enable --now`. `enable --now` on a timer that was already active does not reset its `OnUnitActiveSec` countdown, so a freshly deployed binary could silently wait out the rest of the OLD schedule (up to 6 hours for the full-inventory timer) before its first real run - found live, a reinstalled host kept reporting its old version and package list for hours despite the new binary being correctly on disk.

## [0.36.0]

### Added

- The Linux client now inventories running systemd services (name, version, active state) instead of every installed dpkg package - base-OS services are filtered out automatically via dpkg's own Priority classification, and each service's version comes from the dpkg package that owns its unit file, where one can be found. This replaces the `packages` field in the Linux client's report with a `services` field; the dashboard's Linux Software view and Linux Clients table now show services accordingly.
- A second, faster "is it still running" status ping (default every 30 minutes, configurable) now runs independently of the full inventory cadence (default every 6 hours, unchanged) - it updates just the active/inactive state of already-known services via a new `POST /api/v1/linux/inventory/service-status` endpoint, without re-scanning OS/CPU/RAM/disks or re-resolving package versions. Both the Client Package tab and Linux Client actions gained a "Status check interval (minutes)" field alongside the existing "Interval (hours)" field.
- **Linux client version bumped to 0.1.1** (independent of the server's own version above, per this project's established per-agent versioning convention) - this client-side change (new inventory field, new report mode) is exactly the kind of update that convention calls for bumping the client on its own schedule.

## [0.35.0]

### Added

- Linux SSH pushes now use one server-managed private key, uploaded through the dashboard (Settings > General > Linux Client update credentials) instead of a raw file path typed in up to three separate places (global settings, and per-push overrides on both Linux Client actions and Linux Client updates - the latter two are removed by this change). The server validates the upload (rejects a `.pub` file or anything that doesn't look like a private key, warns if the key is passphrase-protected) and enforces both NTFS DACL and Owner on the stored file. Existing installs with a previously-configured key path adopt it automatically on first startup after upgrading, no admin action required.

### Fixed

- Closes the root cause of a live `UNPROTECTED PRIVATE KEY FILE` push failure: the stored key file's NTFS **Owner**, not just its access rules, is now explicitly set to SYSTEM - the DACL-only hardening this project's other "restrict this file" helpers use was confirmed insufficient on its own, since `ssh.exe` checks Owner as an independent condition.

## [0.34.2]

### Fixed

- Linux Client updates' "Authentication" field (the auth-mode dropdown) had the same missing-grid-wrapper layout bug the Ingestion Token block had before its v0.30.3 fix - the label text sat cramped against the dropdown with no real gap. A full review of every other field using the same CSS pattern found no other instances (L22).

## [0.34.1]

### Changed

- Moved the theme-toggle button out of the sidebar header, next to the Logout button in the top bar (L21) - both top-level page controls now live in one place.

## [0.34.0]

### Added

- The Clients table now shows an "AWAITING REPORT" badge (replacing STALE) for a client that was just pushed/updated by the server but hasn't sent its own real inventory report back yet - previously this state was indistinguishable from a genuinely stale, unresponsive client. The badge clears itself automatically the moment the client's own next report lands; it does not count toward the Dashboard's "Stale" tile or the CSV export's Stale column while showing.

## [0.33.0]

### Added

- Linux Client updates' manual "Update selected" push can now override the Linux user/password or SSH key path for that push only, instead of always using the account saved in Settings > General > Linux Client update credentials (or AD reuse). Mirrors the per-push override fields Linux Client actions already had; the server-side endpoint already accepted these fields, so this closes a dashboard-only gap.

## [0.32.0]

### Added

- Dashboard gained a "Log out" button in the top bar. Basic Auth (this project's own auth model) has no server-side session to invalidate, so this is a best-effort client-side clear: it sends a request with a deliberately invalid credential so the browser has a chance to drop its cached sign-in, then shows a "Logged out" screen explaining that some browsers only fully clear the cached sign-in once every tab using the site is closed.

## [0.31.1]

### Fixed

- Unified button height/footprint (`min-height: 40px`) across `.primary-button`, `.danger-button`, `.danger-button-ghost`, `.edit-button`, and `.export-button` - previously each used a different sizing strategy, most visibly on the Licenses toolbar where "Add license" and "Export CSV" rendered at noticeably different heights next to each other.

## [0.31.0]

### Added

- AD password, Linux Client update password, and Windows Client updates (WinRM) password fields now show a dots indicator ("••••••••") in place of their usual hint text when a password is currently saved, so an admin can tell at a glance whether a value is configured without it ever being displayed or leaving the field pre-filled.

## [0.30.3]

### Fixed

- The Ingestion Token block on Settings > General had unbounded field width (the token input stretched edge-to-edge for a fixed-length string) and cramped, inconsistent spacing before the "Require ingestion token" checkbox and the Regenerate button - the only field group on the page not wrapped in a grid row. Capped the field width and added proper spacing, matching every other field group's rhythm.

## [0.30.2]

### Fixed

- Dashboard CSS now draws its spacing (`gap`/`padding`) and font sizes from a shared scale (`--space-xs` through `--space-2xl`, `--font-size-xs` through `--font-size-display`) instead of ad-hoc one-off pixel values accumulated across many past sessions. Fixes two concrete layout bugs found during a design review: the Linux Client actions "Targets" field rendered visibly shifted down with an empty gap above it, and General settings' narrow numeric fields (Stale threshold, retention days, HTTP/HTTPS ports) stretched to their full grid-column width instead of a sensible compact size. Also fixes a truncated placeholder on the Client package tab's "Package share path" field. `border-radius`, `margin`, and small (1-2px) chrome spacing were deliberately left untouched.

## [0.30.1]

### Fixed

- Removed the persistent Clients/Windows activated/Office activated/Stale summary bar that duplicated the Dashboard's own tiles on every Clients/Software/Hardware view (and the Linux equivalent). Now shown only on the Dashboard.

## [0.30.0]

### Added

- Linux Client updates gained the same "Trust new host keys automatically" checkbox (paired with a required risk-acknowledgment checkbox) that Linux Client actions already had - previously, recovering from an untrusted-SSH-host-key failure during an update push required switching to the Linux Client actions tab, even though both panels already share the same push pipeline and the same on-disk trust store.

## [0.29.0]

### Added

- Ingestion token enforcement is now an explicit, always-visible "Require ingestion token" setting in Settings > General, decoupled from the token's own value. The token itself is now shown in plaintext at all times (previously write-only, revealed only once immediately after a Regenerate). Turning enforcement off requires an explicit risk acknowledgment - a client-side confirmation, backed by a server-side 409+risk check with its own dedicated acknowledgment field, independent from the unrelated HTTPS-certificate risk gate so acknowledging one can never silently bypass the other in the same save. Disabling enforcement without acknowledgment is rejected before any other settings in the same request (listener rebinds, AD changes) are applied, so a rejected save never leaves live server state ahead of what's persisted to disk. Existing installations upgrading to this version keep their exact current enforcement behavior automatically - enforced if a token was already configured, matching today's real behavior, with no admin action required - and a config-less command-line invocation that supplies `--token` now correctly defaults to enforced as well.

### Fixed

- The two Client Package generator endpoints (Windows GPO `.cmd`, Linux systemd/`install.sh`) now fall back to the server's current live token when the token field is left blank, instead of silently baking in no token at all - matching the already-correct behavior of the direct WinRM/SSH push paths. Placeholder text corrected to describe the actual fallback ("leave empty to use the server's current token").
- Regenerating the ingestion token now refreshes the always-visible token display and blanks the Client Package tab's token fields, so an immediate rebuild picks up the fresh token instead of silently resubmitting the one that was just replaced.
- The ingestion status text on the General Settings page distinguishes "configured", "configured but not enforced", and "configured and required", instead of only reporting whether a token exists; the Regenerate confirmation text is likewise conditioned on the actual current enforcement state, and defaults to the stronger warning rather than the weaker one if that state ever fails to load.
- The token display renders in the app's monospace `.mono` style, consistent with every other machine-fact value (IPs, versions, certificate thumbprints).

## [0.28.0]

### Added

- Two new dashboard tabs, "Linux Client actions" and "Linux Client updates", bring Linux client deployment to full parity with the existing Windows flow: SSH-based install/uninstall, automatic outdated-client detection, and an independent push schedule separate from the Windows one.
- Three SSH authentication modes for Linux pushes: stored Linux credentials, an SSH key, or a reused AD account. AD service-identity mode (the server's own running identity) is rejected with a clear error, since there is no SSH equivalent of "run as the service's own identity" - an explicit AD account works fine.
- New `Uninstall-ClientDebianSSH.ps1` script - Linux clients previously had no scripted uninstall path at all.
- Settings > General gains a "Linux Client update credentials" block (username/password/SSH key path) and a `plink.exe`/`pscp.exe` presence check (checked in both an installed-server layout and a dev/build-tree layout), so a missing SSH tool is caught before a push is attempted rather than mid-job. Password-based auth needs `plink.exe`/`pscp.exe`; key-based auth uses Windows' built-in `ssh.exe` and needs neither.
- The Client package tab gains a "Linux package" section: a downloadable zip (client binary, systemd unit files, a self-contained `install.sh`) for environments without SSH connectivity from the dashboard server. This path never shells out to `plink.exe`/`pscp.exe`.

### Changed

- The existing "Client actions"/"Client updates" tabs are now labeled "Windows Client actions"/"Windows Client updates" - label text only, no behavior change.
- `plink.exe`/`pscp.exe` (PuTTY, MIT-licensed) are now bundled directly in `deploy\linux-client\` and tracked in the repository - Authenticode signature and SHA-256 verified against the official 0.84 release before being added (recorded in `deploy\linux-client\NOTICE`) - instead of requiring every deployer to download them separately before password-based Linux SSH push would work at all.

### Fixed

- Every field that reaches a generated SSH command, a generated systemd unit file, or a generated `install.sh` is validated against a POSIX shell-metacharacter denylist (`ValidatePosixShellSafe`/`Test-PosixShellSafe`, shared with the existing Windows-side validator's design) before it's used to build a string, closing off shell-injection via hostnames, paths, or other operator-supplied values in the new Linux SSH job pipeline.
- SSH credentials (password, SSH key path) are passed to `ssh.exe`/`plink.exe` over redirected stdin, never as child-process command-line arguments, matching the existing Windows WinRM push path's own approach - keeps secrets out of process listings and command-line-based logging.
- The new `LinuxUpdatePassword` setting is DPAPI-encrypted at rest (`server-config.json` stores a `dpapi:`-prefixed value, never plaintext) and round-trips correctly across a server restart, matching how the existing AD/WebUI/ingestion-token/Windows-update passwords are already protected.
- The generated `install.sh` is written with forced LF line endings (not the .NET default `Environment.NewLine`, which produced CRLF and broke the script's shebang/`set -e` behavior on the actual Linux target); the paired `GenerateSystemdUnitLines`/`New-SystemdUnitFiles` (C#/PowerShell) generators produce character-for-character identical `ExecStart`/`OnUnitActiveSec` output for the same inputs.
- The Windows WinRM client push (manual "Windows Client actions" push and the scheduled "Windows Client updates" push) now sends the server's current ingestion token to every install/reinstall - it never did before, so any client (re)installed through either push has been getting no token at all since ingestion authentication was introduced. Harmless while the server's own token was never actually enforced; once a real token is configured (auto-generated or regenerated), every such push left the target unable to authenticate its inventory reports, with no indication why - reported live as "clients stopped connecting after regenerating the token, reinstalling via the UI doesn't help."
- The Linux SSH push (manual "Linux Client actions" and the scheduled "Linux Client updates" push) had the identical gap: a blank "Ingestion token" field (the default state - its placeholder used to say "leave empty if not used") or a stale token saved with an older Linux package now falls back to the server's current live token instead of silently installing/reinstalling with none.
- Dashboard static files (`app.js`, `index.html`, `styles.css`, `favicon.svg`) are now served with `Cache-Control: no-cache`, so a browser revalidates before using a cached copy instead of potentially showing a stale dashboard build after a server update until a hard refresh.
- `Install-Server.ps1` now mirrors the Windows GPO client's own "copy in if present" behavior for the Linux client binary: new `-LinuxClientPackagePath`/`-LinuxClientBinarySourcePath` parameters (the latter defaulting to `build\wil-linux-client`, `Build-LinuxClient.ps1`'s own default output) copy the binary and its version sidecar into the Linux client package folder on every install/reinstall. Previously nothing populated that folder at all, so every dashboard-driven Linux install/update push failed with "Linux client binary was not found" on every server, even freshly installed ones - reported live after hitting the error on the first real install attempt through the new Linux Client actions tab. The script's own error message now also explains where to place the built binary.
- Password-based Linux SSH pushes (plink/pscp) can now recover from an untrusted/unknown SSH host key without interactive access to the Windows account the service runs under (commonly `LocalSystem`, which has no practical way to accept a PuTTY host-key prompt at all): a new per-target trust store (`linux-ssh-known-hosts.json`) pins a fingerprint via plink/pscp's own `-hostkey` flag once confirmed - either manually, via a "Trust and retry" button in the Linux Client actions job log, or automatically for a whole push via an explicit, risk-acknowledged "trust new host keys automatically" opt-in. A host key that changes after being pinned always hard-fails and is never silently re-trusted, even under that opt-in - reported live after a push to a real target failed with "the target's SSH host key is not yet trusted by this machine."

## [0.27.0]

### Added

- Settings > General gains an "Ingestion Token" section: shows whether an ingestion token is configured and lets an admin regenerate it. Write-only on this page, matching the Admin Password page - the current value is not shown here, only revealed once immediately after a regenerate action (it remains viewable in plaintext on the Client package tab's build-package field, as before). The new token is persisted before it takes effect, so a failed save can't leave the server requiring a token that was never written to disk. Regenerating does not rewrite an already-built GPO client package (`Install-ClientGpo.cmd`) - a package built before a regenerate keeps the old token baked in and must be rebuilt from the Client package tab, not just redeployed.

### Fixed

- `_licenses/licenses.json` is now restricted to Administrators+SYSTEM, matching the protection `server-config.json` already had - the license form's "License" field can hold a real product key, not just a category label.
- `Install-Server.ps1` now actually auto-generates a random ingestion token when none is provided and none was previously saved, matching what the wizard's own prompt text has always claimed ("leave blank to auto-generate"). Previously, leaving the token blank left inventory ingestion completely unauthenticated instead of protected by an unseen random value - affected every install that used the Quick Install path (W9), since the ingestion token is not one of its 4 asked questions.

## [0.26.0]

### Added

- Dashboard sidebar now splits inventory into "Windows Inventory" and "Linux Inventory" top-level nav-groups. Linux Inventory gains Software and Hardware (CPU/Storage/RAM) sub-views, grouped and rendered the same way the Windows side already works (client-side aggregation, no server changes - all data already reported by the Linux client). The existing Linux Clients table gains pagination, row expand-for-details (CPU/RAM/Disks summary plus a nested packages table), a Delete button, search filtering, CSV export, and live 30-second refresh, matching the Windows Clients table's own behavior. A new Linux-only summary tile row (Clients/Stale) is shown while any Linux Inventory tab is active.

## [0.25.2]

### Fixed

- `Get-ClientServiceBinaryPath` (Install-Wizard.ps1) and `Get-ServiceBinaryPath` (Deploy-ClientGpo.ps1) read a service's binPath via WMI (`Win32_Service.PathName`) instead of parsing `sc.exe qc`'s text output for a `BINARY_PATH_NAME` label. That label is localized by the OS's own display language, so the previous regex never matched on a non-English Windows host - confirmed missing entirely on a live Russian-language machine. Effects of the bug: Install-Wizard.ps1's "Install client (local)" just-refresh detection (0.25.1) silently never triggered on such hosts, always falling back to asking every question; separately, and more consequentially, Deploy-ClientGpo.ps1's own already-current-skip-reinstall check always saw a `$null` binPath, so `$needsInstall` was always true - every GPO startup-script run silently reinstalled the client, even when nothing had changed, on any non-English-locale machine. Both were the same pre-existing bug in `Deploy-ClientGpo.ps1`; Install-Wizard.ps1 inherited it when it copied the same pattern in 0.25.1.

## [0.25.1]

### Added

- Install-Wizard.ps1's "Install client (local)" flow now offers the same "Just refresh"/"Full reconfigure" choice the "Install server" flow already has, when a client is already installed - reconstructed from the running service's own command line (server URL, share path, token, interval, install path), not a new config file, so it works regardless of whether the client was originally installed via this wizard, a WinRM push, or a GPO package. Falls back to asking every question, unchanged, if the service's command line can't be parsed.

## [0.25.0]

### Added

- Install-Wizard.ps1's "Install server" flow now asks only 4 questions on a genuinely fresh install (listen prefix/port, open-firewall, dashboard username/password) instead of ~21, letting `Install-Server.ps1`'s own defaults apply to everything else (HTTPS, AD sync, ingestion token, client GPO package, debug logging, log retention). Prints a summary after install of what was defaulted and where to change it - HTTPS/AD sync via Settings, the GPO client package via the Client package tab; the auto-generated ingestion token itself isn't shown anywhere in the dashboard, so the summary points at re-running with `-Token <value>` (or "Full reconfigure") instead. The existing "Just refresh"/"Full reconfigure" choice for an already-installed server is unchanged.

## [0.24.0]

### Added

- Column sorting on the Linux Clients dashboard table (Computer/Client version/OS/Software count/Collected), mirroring the existing Windows Clients table's sort pattern - same click-to-sort/click-again-to-reverse behavior, same visual indicator.

### Fixed

- The Description column (both Windows and Linux Clients tables) showed the literal word "Unknown" in the editable input whenever a client had no Description yet - including on a client's very first appearance - instead of a blank field. Root cause: `escapeHtml()` routes every value through the dashboard's generic `text()` helper, which turns an empty string into `"Unknown"` for cells that are meant to show a placeholder word - correct for most columns, wrong for a text input the admin is meant to type into. Fixed by switching the three affected render functions (`formatDescriptionEditor`, `formatLinuxDescriptionEditor`, `formatLinuxAdDescription`) to the existing `escapeHtmlOrEmpty()` helper, which was already built for exactly this case but not used here. Found via live testing while verifying the Description column behaves correctly - confirmed via Playwright against a local console-mode instance with a freshly-reported client that had genuinely never had a Description set.

Version `0.23.1` → `0.24.0` (MINOR - the sorting addition; the Description fix rides along in the same bump since both landed in the same change).

## [0.23.1]

### Fixed

- `Install-ClientDebianSSH.ps1` password-based push was broken end to end against a real fleet, found only by live testing (never caught by Pester, since the affected code paths are always mocked in tests):
  - `ProcessStartInfo.ArgumentList` does not exist on the .NET Framework build Windows PowerShell 5.1 ships with (needs .NET Framework 4.7.1+), so every password-auth attempt failed immediately with a PowerShell property error.
  - Answering plink's interactive host-key/password prompts by watching redirected stdout/stderr and writing to redirected stdin cannot work at all: plink writes those prompts directly to the process's console, not the redirected streams, so the prompt text was never seen and the typed answer was never delivered - this silently hung every password-auth call that actually needed a password (as opposed to authenticating for free via an already-loaded SSH agent key). Replaced with `-pwfile` (reads the password from a short-lived, current-user-only temp file - added in PuTTY 0.81) plus `-batch`, which needs no interactive prompt handling at all and fails fast with a clear, actionable message if a target's host key isn't yet trusted by this machine.
  - `$ErrorActionPreference = 'Stop'` combined with `2>&1` turned any stderr output from ssh.exe/plink.exe - including completely normal, successful output like `systemctl enable`'s own "Created symlink ..." confirmation - into a terminating error, so a fully successful remote install could be reported as a failure. Native command output is now captured with a temporarily relaxed `$ErrorActionPreference`, judged by exit code instead.
  - The install commands unconditionally prefixed every remote step with `sudo`, which fails outright on a minimal Debian image where the connecting user is already `root` and `sudo` was never installed at all (a real, confirmed case on this project's own test fleet). The `sudo` prefix is now skipped when `-CredentialUsername` is `root`.
  - `ssh.exe`/`scp.exe` (key-auth path) had no `-o ConnectTimeout`, so an unreachable or slow-to-respond target could stall a multi-host push run with no bound.
- `ScriptSyntax.Tests.ps1`'s English-only Cyrillic scan read every file under `deploy\` (among others) as UTF8 text with no extension filter - a legitimately gitignored, user-downloaded `plink.exe`/`pscp.exe` binary in `deploy\linux-client\` produced false-positive Cyrillic matches from raw PE bytes. The scan now skips known binary extensions.

Live-verified against this project's own real Debian/Ubuntu test fleet (13 machines): a real password-based install completed successfully end to end (client binary copied, systemd timer installed and confirmed `active`) on a `sudo`-less root-only target; a 13-host capability survey (key vs. password auth, `sudo` presence) was recorded locally, outside git, per this feature's own design note.

## [0.23.0]

### Added

- Linux client v1 (Debian/Ubuntu, amd64) - a minimal Go-based collector (hostname, OS, CPU, RAM, disks, IP addresses, installed packages), reporting once per run via a systemd timer. Fully independent of the Windows client: its own `/api/v1/linux/*` API and storage, its own "Linux Clients" dashboard tab. The Description field reuses the existing AD Description Sync resolution unchanged - AD-sourced when the host is AD-joined and sync is on, manually editable otherwise.
- `Install-ClientDebianSSH.ps1` - remote install over SSH, supporting both key-based (Windows' built-in OpenSSH client) and password-based (bundled PuTTY `plink.exe`/`pscp.exe`, since the built-in client cannot authenticate with a password non-interactively at all) authentication.

## [0.22.2]

### Fixed

- `Install-Server.ps1` threw `VariableIsUndefined` for `$listenPrefixPort` whenever `-OpenFirewall` was used with HTTPS left disabled (the common case: HTTP-only install, firewall rule requested) - the variable was only ever computed inside an `if ($UseHttps ...)` block, but read unconditionally later by the firewall-rule step. Found via a real install attempt. The port is now parsed unconditionally.

## [0.22.1]

### Fixed

- GitHub Actions CI was running the Pester suite under `pwsh` (PowerShell 7), which reproducibly fails `Test-InstallServerRefreshOnly` with a `System.Web.UI.WebResourceAttribute` load error - PowerShell 7's .NET Core runtime has no GAC, and this project's config-reading test touches a `System.Web.Extensions` type that only resolves through it. Already a known, documented dev-machine quirk (this project's own convention is to run Pester via Windows PowerShell 5.1); CI itself was never updated to match. Switched the test step to `shell: powershell`, and added `-SkipPublisherCheck`/`Import-Module -Force` to reliably replace Windows PowerShell 5.1's own pre-installed Pester 3.4.0. Verified locally with the exact same command sequence before pushing: 33/33 passing.

### Changed

- Refreshed all 7 dashboard screenshots in `docs/images/` - the previous set predated the dark theme, tree sidebar navigation, and most of this project's feature history since (AD integration, Client Auto-Update, AD-editable Description, and more). Captured against a local console-mode instance seeded with synthetic, clearly non-production data (generic hostnames, RFC 5737 documentation IP ranges, a placeholder domain) - same convention the README already documents for its screenshots section.

## [0.22.0]

### Changed

- Client-owned files on a co-located client+server install (`WindowsInventoryLiteClient.exe`, its local JSON report, `client-version.txt`, its debug/deploy logs) now live in their own `client-data` subfolder under `%ProgramData%\WindowsInventoryLite\`, instead of the bare root shared with the server's `server-bin`/`server-data`/`server-content`/`client-package` folders. `Install-Client.ps1` and `Deploy-ClientGpo.ps1` now also pass `--output`/`--debug-log-path` to the client service so its own report and debug log actually land there too, not just the copied executable. Already-installed clients migrate automatically the next time they're installed or updated (WinRM push, GPO startup script, or a manual reinstall) - `Deploy-ClientGpo.ps1`'s existing "is the running service's command line still what we expect" check now detects the old path on its own, no separate migration step needed. The old executable and `client-version.txt` are removed after a successful migration; old data files are left in place and can be removed by hand.
- **Fixed a real data-loss risk**: `Uninstall-Client.ps1` and `Uninstall-ClientWinRM.ps1` previously deleted their entire target folder recursively by default, which - on a machine running both the server and a local client - could delete the server's own `server-config.json` and data folders along with the client. Both scripts now refuse to recursively delete a folder that turns out to be the shared server root (detected by the presence of `server-config.json` there), and print a warning instead.

### PowerShell 5.1 Testing Note

`deploy\client\Deploy-ClientGpo.ps1`, `src\Install-Client.ps1`, and `src\Uninstall-ClientWinRM.ps1` each gained an `if ($MyInvocation.InvocationName -ne '.')` guard around their real install/uninstall logic, matching the pattern `src\Install-Wizard.ps1` already used - this lets Pester dot-source each script to unit-test its pure helper functions without performing a real service install/uninstall.

## [0.21.3]

### Fixed

- `Install-ClientWinRM.ps1`/`Uninstall-ClientWinRM.ps1`: the friendly WinRM error message introduced in 0.21.1 was still wrapped in PowerShell's own full `ErrorRecord` ceremony (invocation position, `CategoryInfo`, `FullyQualifiedErrorId`) whenever it reached a job's captured log, since it was raised via `Write-Error`. Switched to a plain stderr write (`[Console]::Error.WriteLine`), which carries the same message with none of the surrounding noise - the job log now shows one clean line instead of a 6-line block.
- `Client updates`' "Update selected" button showed a bare `Failed to start update job: HTTP 400` on any rejected push, discarding the server's actual error message - the same bug already fixed for `Client actions`' equivalent push button, just never mirrored to this sibling function. Now parses and shows the real message (e.g. "Check \"Configure AD User\" in Settings > General > Active Directory first.").
- `TryResolveAdSyncCredentials`'s rejection message still said "Enable AD sync in Settings..." after "Enable AD sync" was renamed to "Configure AD User" - corrected.
- AD Computer Import ("Load all PC from AD" / "Load PC without client from AD") never checked "Configure AD User" at all, so it kept working off a previously-saved AD account even with the checkbox unchecked - inconsistent with Client actions'/Client updates' own credential checks, and with this feature's own documented scope ("Configure AD User" makes AD credentials available to Client actions, Client updates, **and AD Computer Import**). Now rejects with the same message the other two features use when the checkbox is off.

## [0.21.2]

### Fixed

- **Data loss**: a manually-set Description (entered while AD Description Sync is off) was silently overwritten the next time that client submitted an inventory report - the client's own report never carries an `adDescription` field (only AD sync or a manual edit ever write it), so the report-ingestion write path replaced the whole stored record with one that had lost it. Found by a pre-merge whole-codebase review, not by any single task's own review during the original 0.21.0 feature. `ComputeAdSyncFields` now carries the previous `adDescription`/`adSyncStatus`/`adSyncedAt` forward on every report while sync is off, matching the same carry-forward behavior sync already used for the "not due yet" case. Two new self-tests cover this exact scenario.
- Comment accuracy pass across the whole codebase ahead of merging to `home`: removed 11 dangling references to internal AI-development planning documents/task numbers (`docs/superpowers/...`, `(Task N)`) that a reader outside this repo's own development history has no way to resolve; corrected one comment left over from the `AdSyncEnabled`/`AdDescriptionSyncEnabled` split that still described the old single-flag meaning; added missing explanations for two previously-uncommented magic numbers (a fixed ZIP timestamp constant, and an undocumented `.254` vs `.255` inconsistency between `ExpandInstallTarget`'s two input forms - the inconsistency itself is pre-existing and intentionally left as-is, only now documented); removed disabled, unexplained dead code (`Deploy-ClientGpo.ps1`'s commented-out central-log fragments); corrected the Install Wizard's AD question, which still asked to "Enable Active Directory description sync" when `-AdSyncEnabled` now configures AD identity, not Description sync specifically.
- README.md/README_RU.md: added the `Client package` tab's package-share-path capability to four descriptions that had omitted it in both languages; documented the new WinRM friendly-error-message behavior; removed a hardcoded version reference in README_RU.md.

## [0.21.1]

### Fixed

- `Client updates`' "Use global AD settings" checkbox rendered at a different font size/color than every other checkbox nearby - it lived outside the `.install-grid` context its `Client actions` counterpart gets its muted/13px styling from. Now explicitly matched.
- `Settings > General > Active Directory`: the "Configure AD identity" checkbox sat in a separate group from the Domain/username/password fields it actually governs, reading as unrelated to them. Moved it to the top of the identity/credentials group, directly above the Domain field.
- Renamed "Configure AD identity" to "Configure AD User" throughout the dashboard and both READMEs, for clarity.
- Client details' RAM row listed every module comma-joined on one line (e.g. "16 GB — 4 GB 1332 MHz, 4 GB 1332 MHz, 4 GB 1332 MHz, 4 GB 1332 MHz"), hard to read for machines with several sticks. Now the total (e.g. "16 GB") stays on its own line and each module renders as its own item in a 2-column grid below it.
- The `Certificate` tab's "Delete installed certificate" button had no spacing below it, crowding the "Certificate file (.pfx / .p12)" field directly underneath.
- `Install-ClientWinRM.ps1`/`Uninstall-ClientWinRM.ps1` surfaced a WinRM connection failure's raw, OS-localized exception text verbatim (e.g. Russian text on a Russian-locale target, unreadable to an admin on a different locale) - both scripts now classify the failure by its .NET exception type/error code (not by matching locale-dependent message text) into one of two short, English explanations - "Computer unreachable - could not resolve its name" or "WinRM service is not reachable on this computer" - with the original message still appended for real troubleshooting. Only the name-resolution-failure error code is mapped with real confidence; every other WinRM transport failure falls into the second, more general bucket pending further verification against a live fleet.

## [0.21.0]

### Added

- The Clients table's Description column is now editable directly in the dashboard whenever AD Description Sync is off - previously it was always a read-only cache of AD's own value. `Settings > General > Active Directory` splits the old single "Enable AD sync" checkbox into "Configure AD identity" (domain/credentials, used by Client actions, Client updates, and AD Computer Import) and a new "Sync Description from AD" toggle (just the periodic Description write). Turning identity on but Description sync off keeps AD credentials usable everywhere else while making Description a manually-editable field (column header reads "Description" instead of "AD Description"). Existing deployments that already had AD sync enabled keep syncing Description after the upgrade with no action needed - the new toggle inherits the old flag's value automatically.
- `Client updates` gained the same "Use global AD settings" checkbox `Client actions` got in 0.20.0 - substitutes the AD identity credentials for the saved Client Update account on a push, with the same validation (AD identity must be configured, and a saved account or service identity must actually be usable).

### Changed

- `Client actions`' existing "Use global AD settings" checkbox now depends on "Configure AD identity" specifically rather than the old single AD-sync flag - no behavior change for existing users (the flag it depends on is the one that kept its meaning across the split).

### Fixed

- CSV export (`Clients` tab) always showed "Not found in AD"/"AD unreachable" for a client whose `adSyncStatus` was set that way the last time AD Description Sync ran, even after Sync was turned off and the Description manually edited - the table itself already ignored `adSyncStatus` once sync was off, but the export didn't. The export now checks `adDescriptionSyncEnabled` the same way the table does, so a manually-set Description shows correctly in the export once sync is off.
- `README_RU.md`: fixed reversed word order ("identity AD" -> "AD identity") in the two `Client actions`/`Client updates` paragraphs describing the "Use global AD settings" checkbox requirement.

## [0.20.2]

### Fixed

- The `Clients` table joined a computer's IP addresses onto one comma-separated line, so a machine with several IPs visually stretched the whole Computer column. Now each address renders on its own line (CSV export and the search-match text still use the comma-joined form - only the table cell's HTML rendering changed).

## [0.20.1]

### Fixed

- The `Client actions` panel's narrow-viewport layout bug (documented at the `0.19.x` breakpoint, caused by a `.install-grid .primary-button` selector-specificity conflict with the `@media (max-width: 900px)` reset) turned out to already be resolved as a side effect of the `0.19.2`/`0.19.3` restructuring - the affected controls are no longer direct children of `.install-grid`. Re-verified clean at 900/800/600px.
- Found and fixed a narrower, previously-undiscovered overflow: `.install-right-fields` (the Action/Server URL/WinRM user/password sub-grid introduced in `0.19.2`) kept its 2-column layout down to true phone widths, where its `minmax(180px, ...)`/`minmax(140px, ...)` combined minimum (332px) no longer fit and caused real horizontal page overflow. Added a `@media (max-width: 480px)` rule collapsing it to one column, matching the existing `.install-grid` collapse pattern.

## [0.20.0]

### Added

- `Client actions` has a "Use global AD settings" checkbox next to WinRM user/password: reuses the AD Domain/credentials already configured for AD Description Sync (Settings > General > Active Directory) instead of typing them per push - the server's own service identity if "Use service account identity" is set there, or the saved AD account otherwise. Requires AD sync to actually be enabled and, when not using the service identity, a saved username and password - rejected with a clear error otherwise. The WinRM user/password fields are disabled while it's checked.

## [0.19.3]

### Fixed

- The Targets textarea wrap and the textarea itself both showed a scrollbar for the same overflowing text (a classic CSS Grid/Flexbox "implicit minimum size" issue - a resizable descendant's content-driven intrinsic size can override an explicit `1fr`/percentage sizing intent unless `min-height: 0` says otherwise). Now only the textarea's own scrollbar shows.

### Changed

- "Log retention days" moved out of the `Client actions` form into Settings > General ("Client action log retention (days)", in the Inventory block) as a real global setting, persisted across restarts - every install/uninstall/update push now uses it, instead of re-typing a value (that silently reset to 30 on every page load) on each push.
- Force reinstall/Add to TrustedHosts/Install client moved from their own row at the bottom of the panel into the same block as Action/Server URL/WinRM user/password, right below them - the whole set of install controls now reads as one cluster next to Action instead of split across two separate areas of the page.

## [0.19.2]

### Fixed

- Growing the Targets textarea still made the "Load from AD" buttons scroll out of view (they lived inside the same fixed-height, scrollable wrap as the textarea). Moved them - and the result/warning message area - outside that wrap, into `.install-targets-field`'s normal flow, so they always stay visible and in place regardless of how tall Targets is dragged.
- Action/Server URL/WinRM user/password sat at inconsistent heights depending on which fields were visible (e.g. Install vs Uninstall mode changed how the leftover row height split between them, since each field independently negotiated its own row against the much taller Targets field). Bundled all four into one `.install-right-fields` sub-grid, placed as a single item spanning the same rows Targets does - the outer grid now only ever compares one block's height against Targets', not four independent fields', so they stay pinned together at a consistent top-aligned position in both modes.

## [0.19.1]

### Fixed

- The `2.0.0` textarea `max-height` fix wasn't enough - `.install-targets-field` (the grid cell containing Targets, spanning the same two rows as Action/Server URL/WinRM user/password) still grew along with the bounded textarea, so dragging it still shifted the other fields. Gave the cell itself a fixed 320px height, fully decoupled from its content - dragging Targets now never moves anything else, content past 320px just scrolls internally.

## [2.0.0]

### Added

- `Client actions`' AD import gained a second button, "Load PC without client from AD", alongside the renamed "Load all PC from AD" (was "Load from AD"): pulls the same AD scope but filters out any computer that already has a reporting client (compared against the `Clients` tab's own list), for finding fresh install targets without manually excluding already-covered machines.

### Changed

- "Load from AD" (now "Load all PC from AD") switched from the quiet `.export-button` style to `.primary-button` - it was reading as too easy to miss next to the Targets field.
- The Targets textarea's manual resize handle is now capped (`max-height: 400px`, scrolls internally past that) instead of unbounded - dragging it taller previously inflated the shared grid row it sits in alongside Action/Server URL/WinRM user/password, scattering them apart from each other.

## [0.18.0]

### Added

- `Client actions` has a "Load from AD" button next to Targets: pulls a computer list directly from Active Directory (scoped to one or more Organizational Units configured in Settings > General, or the whole domain if none are set) and replaces the Targets field with it. Reuses the existing AD Domain/credentials already configured for AD Description Sync - nothing new to set up if that's already in use. A single bad/unreachable OU is skipped with a warning rather than failing the whole load.

## [0.17.4]

### Added

- The debug log (`--debug-log-enabled` / General settings) now records a `[Schedule]` line whenever a scheduled client-update push actually starts (job ID, mode, target count) - previously the schedule tick only logged on failure, so there was no way to tell from the log whether a schedule had fired at all, only that it hadn't crashed.

## [0.17.3]

### Fixed

- The sidebar "Client updates" badge stayed blank on a fresh page load until the first 30s poll tick, a tab visibility change, or the user opening Client updates directly - the initial page-load sequence never fetched `GET /api/v1/client-updates`, only `pollForUpdates()`'s own recurring tick did. Added the same badge-only fetch to the initial load.
- In the `Client updates` outdated-clients table, a target only dropped out once the *entire* push job finished, even though `job.results` already grows one entry per target as each one completes (targets are pushed sequentially, one result appended and saved at a time). A machine now drops out of the table as soon as its own result comes back successful, without waiting on the rest of the batch. A failed target is left in the table - it's still outdated.
- The `Client updates` table never refreshed after a schedule-triggered push, even with the tab open and watching - a scheduled push runs entirely server-side (the timer calls into the push logic directly, no HTTP request from any browser involved), so no open tab had any way to learn a new job existed. The server now tracks the most recent schedule-triggered job's ID and exposes it on `GET /api/v1/client-updates`; an open dashboard tab notices when this ID changes and starts live-polling that job the same way it does for a push it started itself.
- Every settings panel's "Saved."/"Settings saved."/similar confirmation message stayed visible forever once shown, across all six Save actions (WinRM credentials, Client Update Schedule, Client package, General settings, Admin password, plus the "Saved credentials deleted." message) - none of them ever hid it again except on the next save. Extracted the shared `showSavedMessage` helper: a success message now auto-hides after 30s (tracking its own pending timer so repeated saves don't stack them); error messages are left alone, as before.
- Interval-mode schedule pushes could redundantly re-push to a machine they had just finished updating: a successful push only becomes visible to the outdated-clients calculation once that client's own next inventory report arrives, so a schedule interval shorter than the client's own reporting interval kept re-selecting it as still outdated. A successful install push now patches the target's stored report version immediately, closing the gap - the client's own next report just confirms the same version once it arrives.

## [0.17.2]

### Security

- `SaveServerConfigValues` read-modify-wrote `server-config.json` (which holds DPAPI-encrypted secrets) with no lock. With the new Client Update Schedule's two unattended background timers plus every HTTP-driven settings save, concurrent writers could interleave and silently lose an update. Now serialized behind a dedicated lock and written atomically (temp file + `File.Replace`/`File.Move`) instead of a direct in-place `File.WriteAllText`.
- `-CredentialPassword` on `Install-ClientWinRM.ps1`/`Uninstall-ClientWinRM.ps1` was a plaintext `[string]` parameter, visible in local process listings and left in PowerShell history for as long as the session is kept. Changed to `[System.Security.SecureString]`; the production dashboard-driven path was already unaffected (it builds `-Credential` directly), this only hardens manual/standalone invocation. `README.md`/`README_RU.md` updated to match.
- Fixed an XSS regression: `cpu.cores`/`speedMhz` (Hardware tab and Clients table) and `capacityMb`/`ramTotalMb` (RAM module list, Clients table) were interpolated straight into `innerHTML` instead of being coerced through `Number(x) || 0` like every other numeric field on the dashboard.
- Eight config-mutating endpoints (`ConfigureServerSettings`, `ConfigureClientUpdateCredentials`, `ConfigureClientUpdateSchedule`, `ChangeAdminPassword`, `CreateLicense`, `UpdateLicense`, `StartClientAction`, `ConfigureClientPackage`) accepted a missing/malformed JSON body without a null check, several of them proceeding to dereference the resulting `null` payload. All eight now reject with `400` on an empty or unparseable body instead of failing further downstream.
- `ConfigureClientPackage`'s `intervalHours` silently clamped out-of-range input (e.g. `999` became `24`) instead of rejecting it - a caller had no way to tell the value it sent was not the value that got saved. Now rejects out-of-range/non-numeric input with `400`, matching this API's reject-don't-clamp convention elsewhere.
- `ChangeAdminPassword` returned a bare `{"status":"ok"}` instead of echoing the resource's own GET-status shape, the only config POST on this API that didn't. Now calls `SendAdminPasswordStatus` like every sibling endpoint.

### Changed

- WinRM credentials panel and Schedule panel: Save buttons wrapped in `.pkg-buttons` for layout consistency with the rest of the dashboard's button groups; "Delete saved credentials" switched from `.export-button` to `.danger-button-ghost` to match this dashboard's destructive-action styling convention.
- Added a baseline `:focus-visible` outline so keyboard navigation has visible focus indication across the dashboard (previously relied entirely on browser defaults).
- Clients table rows for stale clients (no report within the expected interval) now carry a `STALE` badge, matching the existing badge pattern used for USB devices.

All of the above were found by two review passes (server/PowerShell/dashboard-client security review, and frontend/API design consistency review) requested against the full codebase, plus additional gaps found during independent verification of the reviewers' findings. Verified via the C# self-test suite (45/45), the Pester suite (18/18), and live Playwright/HTTP checks against a local console-mode instance.

## [0.17.1]

### Security

- **Critical: command injection via `serverUrl` on the WinRM push path (`POST /api/v1/client-install`), leading to remote code execution on target machines.** `Deploy-ClientGpo.ps1`'s `sc.exe create` command line (introduced by the `0.16.4` quoting fix, which switched service creation to `cmd.exe /c` for a different bug) escaped only `"` before embedding `ServerUrl`/`Token`, but `cmd.exe`'s `&`/`|`/`<`/`>`/`^` are not neutralized by surrounding double quotes - a well-known quirk, confirmed by direct reproduction against the real code path. `Client actions`' `serverUrl` field reached this sink completely unvalidated (the `0.15.1` metacharacter guard only covered the separate GPO-`.cmd`-generation path), and with no credential supplied the resulting WinRM session runs as the server's own service identity - a dashboard user could push an install with a crafted `serverUrl` and run arbitrary commands, as that privileged identity, on every target machine. Fixed by rejecting the same unsafe characters at the server's entry point (`StartClientAction`) and, for defense-in-depth, at the `sc.exe` sink itself in `Deploy-ClientGpo.ps1`, `Install-Client.ps1`, and `Install-Server.ps1`. Confirmed the fix blocks the exact reproduced payload and does not reject a legitimate URL, verified live against a running instance. Found via a dedicated security review of the PowerShell scripts.

## [0.17.0]

### Added

- `Client updates` has a Schedule section: push automatically once at a chosen date/time, or every N hours, targeting whichever clients are outdated when the schedule fires. Configured entirely from the dashboard; persists across service restarts; uses the same saved-account/service-identity credential fallback as a manual push with blank fields.

## [0.16.11]

### Changed

- "Sync mode" moved out of the old wide top row into the same fixed-width panel as "Enable AD sync" (420px, matching the identity panel below it). "Sync interval (hours)" is now hidden entirely when Sync mode is "On inventory report" (it has no effect in that mode) and appears next to "Sync mode" only when "Periodic timer" is selected. Verified with Playwright, both sync modes.

## [0.16.10]

### Changed

- Reworked the Active Directory settings layout: "Domain", "Use service account identity", "AD username", and "AD password" moved out of the wide multi-column `general-grid` into their own single-column panel capped at 420px, instead of stretching a domain/account field edge-to-edge or packing it into a row with unrelated fields. "Enable AD sync", "Sync mode", and "Sync interval" stay in the original row layout above it. Verified with Playwright against a local console-mode instance, light and dark theme.

## [0.16.9]

### Fixed

- The Active Directory settings grid (`general-grid`, 3 columns) packed "Domain" into the same row as "Use service account identity"/"AD username" once the identity checkbox was unchecked and those two extra fields became visible - straddling two unrelated field groups across one row. "Domain" now spans the full row, keeping "Enable AD sync/Sync mode/Sync interval" as one row and "Use service account identity/AD username/AD password" as the next.
- `Client package`'s "outdated" warning (`net35VersionMismatch`/`net40VersionMismatch`) compared the packaged client's version against the *server's* own version - a check that only made sense back when both tracked one shared project version. Now that the client version is decoupled from the server version (see the versioning note above), this comparison is permanently meaningless and would have permanently flagged every correctly-built package as outdated. Removed the check, the warning UI, and the download confirmation prompt it drove; `Install-Server.ps1`'s existing unconditional rebuild-and-copy of the client package on every run (0.14.0) is what actually keeps this package fresh.

## [0.16.8]

### Added

- Both compiled executables now carry a proper Win32 version resource (Explorer's Properties > Details tab previously showed `0.0.0.0` and blank product info for both exes) - product name, description, and file/product version are now populated, sourced from each executable's own `Program.ProductVersion` constant so they can't drift out of sync with what the app reports at runtime.

### Fixed

- The sidebar "Client updates" badge count never refreshed on its own - it only updated on page load or when the Client updates tab was opened, unlike the rest of the dashboard's 30-second live auto-refresh (v0.15.0). `pollForUpdates()` now also polls `GET /api/v1/client-updates` on every tick and updates the badge, without touching the tab's own table/checkboxes (a full re-render there would have silently cleared an in-progress selection if the tab happened to be open when a poll landed).

## [0.16.7]

### Fixed

- `Client updates`' "Save" button cleared the password field after a successful save but left the username field exactly as typed, so clicking "Update selected" right after "Save" without retyping anything reproduced the identical mismatched-credential-pair bug fixed in 0.16.6 (real username paired with a blank password sent straight to WinRM), just triggered by the save action instead of a page load. Confirmed live: `klg-wsw8-004` failed with "Access denied" after this exact save-then-push sequence. `saveClientUpdateCredentials` now clears both fields on success and refreshes the read-only "Saved account" hint, so the push form always returns to genuinely blank after a save.

## [0.16.6]

### Fixed

- `Client updates` auto-filled the saved username into the push form's `Client update username` field on every page load, while the password field is never pre-filled by design. A push made with an untouched, "empty-looking" form therefore sent a real username paired with a genuinely blank password straight to WinRM instead of triggering the 0.16.3 saved-account fallback (which only substitutes when *both* fields are blank) - producing "Access denied" even though the saved account itself was reachable and correct, confirmed live against `KLG-WSW8-007`. The saved account is now shown as a read-only "Saved account: ..." hint instead of being written into the input, so leaving the form untouched submits two genuinely blank fields.

### Added

- `Client updates` has a "Delete saved credentials" button to clear the saved WinRM account, useful when re-testing the fallback-to-service-identity path without having to overwrite the saved fields with blanks by hand.

## [0.16.5]

### Fixed

- `Install-Server.ps1 -ClientPackagePath\Deploy-ClientGpo.ps1` (the script every WinRM push - both `Client actions` and `Client updates` - actually deploys to targets, since the server always sources it from `ClientPackagePath`) was never refreshed by a plain "Just refresh" server reinstall, only by the rarer `-ClientServerUrl`/`-ClientPackageSourcePath` paths. The two client executables in `ClientPackagePath` were already kept current on every run (fixed in 0.14.0), but `Deploy-ClientGpo.ps1` was missed - meaning a server upgrade that only bumped the exe silently left every future WinRM push deploying whatever version of that script happened to exist the last time a full package request was made, including the pre-0.16.4 version with the `sc.exe` 1639 bug this session's testing had just fixed at the source. Now copied unconditionally alongside the two executables on every server install/reinstall.

## [0.16.4]

### Fixed

- Service creation (`Install-Client.ps1`, `Install-Server.ps1`, and `Deploy-ClientGpo.ps1`, the script a GPO/WinRM push runs on the target) failed with `sc.exe exit code: 1639` ("invalid command line", `sc.exe` printing its own usage text instead of a specific error) on at least Windows PowerShell 4.0. Root cause, confirmed live on a real Windows 8 target: `sc.exe create`'s `binPath=` value must itself contain embedded double quotes around the executable path, and passing that as one element of a PowerShell array via `& sc.exe @Arguments` does not reliably preserve those embedded quotes in the command line `sc.exe` actually receives - some PowerShell engines corrupt it, breaking the argument apart. Verified two ways on the affected machine: the array form reproduced the exact failure in isolation (no WinRM involved), and building the same command as one string with the quotes backslash-escaped and invoking through `cmd.exe /c` succeeded. All three scripts' `create` call now goes through this `cmd.exe /c` form; every other `sc.exe` call (query/stop/delete/description/start) has no embedded quotes in its arguments and was unaffected, so those are unchanged.

## [0.16.3]

### Fixed

- `Client updates`' saved WinRM credentials (`Client update username`/`Client update password`) were stored correctly but never actually used by a push. The dashboard's password field is cleared right after a successful Save (the real value is never sent back to the browser), and `Update selected` read straight from that same now-empty field - so every push after the first Save silently ran under the server's own service identity instead of the saved account, with no error until that identity turned out to lack rights on a target ("Access denied" from WinRM, reported live against a real Windows 8 target that a manually-supplied credential could reach fine). Fixed by having the dashboard send a `useSavedCredentials` flag with the push request; the server now falls back to the saved account when both the request's username and password are blank, still letting a freshly-typed per-push override take priority, and leaving `Client actions` (which never sends the flag) completely unaffected.

## [0.16.2]

### Fixed

- Dark theme reset to light on every page reload. Root cause: the `Content-Security-Policy` header added in 0.15.1 set `script-src 'self'` with no `'unsafe-inline'` or hash, which silently blocked `index.html`'s inline theme-restore `<script>` (reads `localStorage` before `styles.css` loads, to avoid a flash of the wrong theme on load). The script never ran, so the page always fell back to the OS's `prefers-color-scheme`, ignoring the saved preference - `toggleTheme()` itself still worked and still saved to `localStorage` correctly, only the on-load restore was broken. Fixed by adding that script's exact `sha256` hash to `script-src`, allowing only this one specific, unchanging inline script rather than a blanket `'unsafe-inline'` that would have reopened the original XSS backstop the CSP was added for.

## [0.16.1]

### Changed

- `Client updates` no longer disables Windows 7/8/8.1 targets - every outdated client can now be selected for a WinRM push, since WinRM reliability on those OS versions was a client-side issue that has since been fixed. The `eligible`/`blocked` split is gone from `GET /api/v1/client-updates`, replaced by a flat `updates` list and a single `outdatedCount`.

### Fixed

- `Install-Client.ps1` and `Collect-WindowsInventoryLite.ps1` (the two client-side scripts meant to run directly on a client machine, not just build/deploy from a server) used `$PSScriptRoot`, which is unset for a top-level script under Windows PowerShell 2.0 - it only started working outside modules in PS 3.0. Both scripts declared `#requires -Version 2.0` but would fail immediately on a real PS 2.0 host. Fixed by resolving the script's own path via `$MyInvocation.MyCommand.Path` instead, which works correctly back to PS 2.0. Server-side scripts (`Install-Server.ps1`, `Install-Wizard.ps1`, `New-ClientGpoPackage.ps1`, `Build-Server.ps1`, `Build-Client.ps1`) keep using `$PSScriptRoot` unchanged - they run on the server/build machine, which this project now assumes is PowerShell 5.1+.

## [0.16.0]

### Added

- Dashboard `Client updates` tab (Installation section): shows which reporting clients are running a version other than the current client package, with a WinRM push to update selected clients. Windows 7/8/8.1 targets are listed but not selectable, since WinRM is unreliable against them. An optional dedicated WinRM credential can be saved as a fallback to the service's own identity, encrypted at rest the same way as other stored secrets.

## [0.15.1]

### Security

- Fixed a command-injection vulnerability in `Install-ClientGpo.cmd` generation (`GenerateCmdLines` in the server, mirrored in `New-ClientGpoPackage.ps1`): `serverUrl` and `packageSharePath` were written to the `.cmd` file with no surrounding quotes, and `token`'s quoting could be broken out of with an embedded `"`. A value containing `&`, `|`, `<`, `>`, `^`, `"`, or a line break turned the generated script into an attacker-controlled command that a GPO computer startup script later runs as SYSTEM on every deployed client. Both the server's `client-package/configure` endpoint and the standalone script now reject any of these characters in `serverUrl`, `token`, or `packageSharePath` before generating the file.
- The inventory ingestion token (`X-Inventory-Token`) is now compared with the project's existing constant-time comparison (`FixedTimeEquals`), matching how `WebPassword` and the admin password are already compared, instead of a plain `!=` that could leak the token byte-by-byte via response timing.
- AD lookup error messages written to the Event Log and debug log are now passed through the existing log-injection sanitizer (`SanitizeForLog`), closing the one field that bypassed it.
- While Basic Auth is unconfigured, the entire management API (dashboard, settings, certificate import, WinRM client actions, initial admin-password setup) now only accepts requests from the local machine, instead of being reachable by anyone who can reach the port. `POST /api/v1/inventory` is unaffected, since it is already gated by its own Token. Pass `-WebUsername`/`-WebPassword` to `Install-Server.ps1` at install time, or configure Basic Auth from the server console, to manage the server remotely right away.
- `server-config.json`'s restrictive ACL (Administrators + SYSTEM only) is now reapplied on every write by the server itself, not just at install time, so it cannot drift back to a broader inherited ACL if the file is ever deleted and recreated while the service is running.
- The dashboard now sends a `Content-Security-Policy` header on every response, as a backstop against a future unescaped rendering sink.

## [0.15.0]

### Added

- The dashboard now polls for new inventory data every 30 seconds and updates in place, without disturbing the current page, sort, search, or any expanded detail rows. Polling pauses while the browser tab isn't visible and catches up immediately when it becomes visible again.

### Fixed

- Expanded detail rows (Clients/Software/Hardware "show details") no longer collapse when the table re-renders for an unrelated reason (e.g. clicking the pager's Next/Prev buttons).

## [0.14.0]

### Fixed

- `Install-Client.ps1` and `Install-Server.ps1` now rebuild `build\*.exe` fresh every run when using the default (not caller-supplied) executable path, instead of only building when the file was entirely missing. A stale binary left over from an earlier session was previously reused silently, with no version-mismatch warning - found via live testing of `Install-Wizard.ps1`'s "Install client (local)" flow.
- Fixed a resulting double build of the client executables in `Install-Server.ps1`, since `Build-Server.ps1` already refreshes them as a side effect of building the server.

### Added

- `Install-Wizard.ps1`'s "Install server" flow now detects an existing installation and offers a "just refresh" option that skips all questions and reapplies the current saved settings as-is, instead of requiring every question to be re-answered on a re-run.

## [0.13.0]

### Added

- `Install-Wizard.ps1` - an interactive console menu covering all install/uninstall actions (server, local client, remote client via WinRM, and their uninstalls), for administrators unfamiliar with the project's flag-based scripts. Supports `-WhatIf` to preview the resolved command before running anything.
- `Uninstall-Server.ps1` - previously only client-side uninstall scripts existed; this adds the missing server-side counterpart. Preserves inventory data and configuration by default; `-RemoveData` opts into full removal.

## [0.12.0]

### Added

- The Clients and Software inventory tables are now paginated, with page size adapting live to the browser window's height. The Hardware CPU/Storage/RAM tables are paginated with a fixed page size.
- The Inventory summary tiles (client count, activation counts, stale count) moved to the top of the Inventory section and are more compact.
- Swapped the `Collected`/`AD Description` column order in the Clients table.

## [0.11.0]

### Added

- `WebPassword` and `Token` are now encrypted at rest with Windows DPAPI, matching `AdPassword`. Any secret still stored as plaintext from an older install is migrated to encrypted form automatically on the next service start - no manual action needed.

### Fixed

- Confirmed `CertificatePfxPassword` was never persisted to `server-config.json` in the first place (it is used once, transiently, for a PFX import) - corrected an earlier design assumption to the contrary before it shipped.

## [0.10.1]

### Fixed

- The Client Package page's grid layout broke when the "Package share path" field was added (a 4th field, but the shared `.pkg-grid` CSS was still templated for 3) - `Ingestion token` and `Interval` were squeezed into the wrong tracks and the Save/Download buttons wrapped onto their own row. Found via a live Playwright design review.
- The first fix attempt (an ID-scoped override) introduced a worse bug: it silently un-collapsed the grid on mobile, overflowing a 480px viewport, since an ID selector outranks the mobile breakpoint's plain-class collapse rule regardless of source order. Replaced with a modifier class instead, matching the existing `.general-grid`/`.admin-password-grid` pattern.

## [0.10.0]

### Added

- `Install-Server.ps1` now keeps the client package's executables current on every run, not just at first install - it builds them (via `Build-Client.ps1`, matching how `-ServerExecutablePath` already worked) if missing and always copies the current build into `ClientPackagePath`. Previously, `ClientPackagePath` was only ever populated from `-ClientPackageSourcePath` (`dist\gpo-client`), an easy-to-forget separate packaging step - a server reinstall/upgrade with no extra flags left a stale client package in place with no warning.
- `Install-Server.ps1` gains `-ClientServerUrl` (opt-in, no derived default - guessing wrong would silently ship a broken GPO package): when set, it produces a complete, ready-to-deploy GPO package (both client executables, `Deploy-ClientGpo.ps1`, and a fully configured `Install-ClientGpo.cmd`) directly in `ClientPackagePath` by calling `New-ClientGpoPackage.ps1`, instead of a separate manual packaging step or dashboard visit. New `-ClientIntervalHours` (default 6) and `-PackageSharePath` accompany it; `-Token` is reused from the server's own ingestion token.
- Moved "Package share path" up to sit directly under "Server URL" on the Client Package dashboard page - it was easy to miss below the interval field.

## [0.9.0]

Client-package deployment usability, driven by a real GPO deployment failure on the live test stand: the client wasn't installing because the GPO startup script's package share path had no dashboard-configurable equivalent, and the deployed client package could silently go stale relative to the server with no warning.

### Added

- `Build-Server.ps1` now also builds both client targets (Net35, Net40) into `build\`, so the executables `New-ClientGpoPackage.ps1` looks for by default are always current after a server build - no separate step to remember.
- Client package share path is now configurable on the Client Package dashboard page and via `POST /api/v1/client-package/configure` (`packageSharePath`) - needed whenever the GPO startup script and the client files are deployed to different locations (e.g. script in SYSVOL, files on a separate share). Previously only `New-ClientGpoPackage.ps1 -PackageSharePath` could set this, and any later dashboard-driven save silently reset it back to the script's own folder.
- The Client Package page now compares the packaged client executables' versions against the running server's version and flags a mismatch. `GET /api/v1/client-package` gains `serverVersion`, `net35VersionMismatch`, `net40VersionMismatch`.
- `POST /api/v1/client-package/download` now refuses (400, with a clear message) to produce a package before the server URL has been configured, or when no client executable is present at all - previously it would silently include whatever partial set of files existed. Downloading a package with a version-mismatched client still works, but the dashboard now asks for confirmation first.

### Fixed

- An off-by-one in the new `ParseCmdSettings` extension (parsing `PACKAGE_ROOT` back out of the generated `.cmd`) miscounted the `"set PACKAGE_ROOT="` prefix length, corrupting the round-tripped default value - caught immediately via a new self-test before it shipped.

## [0.8.2]

Whole-branch review pass (security + code quality) covering everything added for AD Description Sync, including the live-stand follow-ups. No Critical or Important findings in security or concurrency; documentation and build-script findings fixed below.

### Fixed

- `Build-Server.ps1`/`Build-Client.ps1` did not check `csc.exe`'s exit code, so a failed compile could print "Server/Client executable: ..." and leave a stale binary in place without any visible error - this is what led to an earlier false-positive "server does not compile" review finding, and would have hidden a real one just as easily. Both scripts now throw on a nonzero exit code.
- `docs/threat-model.md` and `README_RU.md` still said the AD password is stored in plaintext; it has been DPAPI-encrypted since 0.8.0. Corrected both.
- `Install-Server.ps1` gained `-DebugLogEnabled`/`-DebugLogPath` parameters - the debug log feature existed on the server exe and in `server-config.json` since 0.8.0 but was never exposed as an install-time parameter, unlike every other setting in this project.
- Added the AD sync and debug-log parameters to the `Install-Server.ps1` table in both READMEs, and added a Diagnostics section describing the debug log to both READMEs (was previously undocumented outside the CHANGELOG).
- A stale code comment in `AdLookupService.cs` still referenced `InventoryServer.ApplyAdSync`, a method split into `ComputeAdSyncFields`/`ApplyAdSyncFields` earlier in this branch.
- The AD username is now sanitized (CRLF-escaped) before being written into a log line, matching the computer name right next to it.

## [0.8.1]

### Fixed

- Timer-mode AD sync's background sweep did not run for a full `AdSyncIntervalHours` (24h by default) after being enabled or reconfigured - its due time was set to the interval itself instead of firing almost immediately, making timer mode look completely inert for the first day of use. The sweep now starts right after enabling/reconfiguring; each computer's own AD data still only refreshes on its own schedule.

## [0.8.0]

Live-stand follow-up to 0.7.0's AD Description sync, driven by testing against a real Active Directory environment.

### Added

- Optional debug log file on both server and client (`--debug-log-enabled` / `DebugLogEnabled`, off by default), writing plain-text lines for AD lookups, client-server report traffic, and unhandled errors - independent of the Windows Event Log, which depends on this machine already having (or being able to auto-register) the relevant event source.
- AD password is now encrypted at rest in `server-config.json` (Windows DPAPI, `LocalMachine` scope) instead of stored in plaintext, both when saved from the dashboard and when set at install time (`Install-Server.ps1 -AdPassword`).

### Fixed

- Client never negotiated TLS 1.2 explicitly; on older .NET Framework/Windows defaults this could leave the HTTPS handshake unable to complete against a server that only accepts TLS 1.2, while plain HTTP kept working - masking the real cause behind what looked like a routing/config problem.
- A computer stuck on "AD unreachable" after a transient AD outage no longer waits out the full sync interval before retrying - the sync timestamp is no longer advanced on a failed lookup.
- The AD/LDAP lookup no longer runs inside the lock that serializes inventory-report writes, so a slow or unreachable AD can no longer delay ingestion for the rest of the fleet.
- `AdSyncIntervalHours` now enforces the same 1-8760 range on the CLI/config-file path that the settings API already enforced.
- A CSS specificity bug hid the AD credential fields incorrectly in some cases; `.hidden` now reliably wins over more specific component rules.
- Client-supplied computer names are now escaped before being written into Event Log or debug-log lines, closing a log-forging gap.

## [0.7.0]

### Added

- Active Directory Description sync for the Clients table - optional, off by default. When enabled, the server looks up each reporting computer's AD `description` attribute and shows it as a read-only column; the dashboard never writes back to AD.
- Two sync modes: **on inventory report** (default - refreshes a computer's cached AD data when it next reports, if the cached value is older than the configured sync interval) and **periodic timer** (refreshes every known computer on a fixed schedule, including ones that have stopped reporting).
- AD authentication defaults to the server's own Windows Service identity; explicit credentials (username/password, stored in `server-config.json` like `WebPassword`) can be used instead, toggled via "Use service account identity" in Settings > General or `-AdSyncEnabled`/`-AdUseServiceAccount` at install time (`Install-Server.ps1`).
- New `Description` column on the Clients table and in its CSV export, showing "Not found in AD" or "AD unreachable" when a lookup can't resolve.
- `AdLookupService` escapes client-reported computer names per RFC 4515 before building LDAP filters, closing off LDAP injection from a client-controlled value.

## [0.6.1]

Follow-up review of 0.6.0's new code and comments.

### Fixed

- The checkmark SVG markup for the on/off status dot was duplicated verbatim in two functions (`activationBadge`, `setStatusDot`). Extracted to a shared `CHECK_DOT_SVG` constant.
- The Connection status panel's dots (`setStatusDot`) had no accessible treatment at all - unlike the Clients table's activation dots, which are the only content in their cell and get `role="img"`/`aria-label`, these sit next to text that already states the same thing ("HTTP" + "Port 8080"/"Disabled"), so they're decorative rather than the only source of the information. Marked them `aria-hidden="true"` instead of leaving them unlabeled.
- A comment above `.status-dot` in styles.css still said "Windows/Office activation indicator in the Clients table" after the same class was reused for the Connection status panel. Updated to describe both.

### Verified, not changed

- Checked whether the two `.dashboard-card` elements on the Dashboard page (Software/Hardware) have a real gap between them, since a screenshot looked like they might - confirmed via computed styles that they sit flush with zero margin on both sides, which is intentional (the flat design spec calls for elements separated by borders/color, not shadows or gaps everywhere), not an accidental missing-spacing bug.

Version 0.6.0 -> 0.6.1.

Design pass based on a live review of the running dashboard (seeded with sample data and inspected via Playwright).

### Added

- Every count and measurement on the dashboard (stat tiles, bar-chart values, Hardware table cores/clock/size/machine counts) now renders in the same monospace/tabular-figure family as IP addresses and version strings, instead of just the three original spots. The whole dashboard reads as one consistent instrument panel for machine facts rather than mixing number styles.
- The "Stale >Nh" tile gets a distinct amber treatment (reusing the existing USB-badge amber, no new color) whenever it's non-zero - it's the one tile that calls for action; the others are neutral counts.
- Settings > General gained a "Connection status" panel showing live HTTP/HTTPS reachability and certificate validity at a glance, reusing data the settings endpoint already returns. Previously the page left a large empty area below the form with no summary of current state anywhere in the UI.
- Windows/Office activation in the Clients table is now a compact checkmark-dot indicator (reusing the same mark as the project logo) instead of "Activated"/"Not detected" text, which wrapped onto a second line at normal column widths and broke row rhythm.
- The sidebar's section list has a subtle dotted divider between groups, echoing the connector lines in the project's own logo (an org-chart of nodes) instead of a plain gap.

### Changed

- Dropped the always-visible "Computers" comma-list column from the Hardware (CPU/Storage/RAM) and Software tables - it duplicated the same computer list already available one click away (clicking the model/name link expands a details row with the full list), and became an unreadable wall of text once more than a handful of machines shared a value.
- "Delete" buttons for routine, frequent, reversible-ish actions (removing a host record, a license entry, a certificate-history log line) are now a quiet outlined style, red only on hover. The solid red fill is reserved for the one genuinely consequential delete in the app - removing the installed certificate, which can turn HTTPS off.

## [0.5.0]

This entry consolidates everything built in this release cycle — dual HTTP/HTTPS listeners, a security and code-quality review, a dark theme, a project icon, and dashboard design-token/typography work — into one version instead of the string of point releases (0.5.1 through 0.10.0) it actually shipped as internally. Only the net result is documented below.

### Added

- New Dashboard "Software" card: the Licenses tile (moved out of the top count row) plus a "Top software" bar chart — the 5 most commonly installed titles across the fleet, counted by distinct computer regardless of which version is installed.
- HTTP and HTTPS now run as two independent listeners on two independent ports instead of one listener that switches protocol. Default HTTP port is `8080` (`-ListenPrefix`, unchanged), default HTTPS port is `8443` (new `-HttpsPort`). Both can run together, HTTPS-only, or HTTP-only.
- HTTP can be disabled entirely once HTTPS is confirmed working, from Settings > General or `Install-Server.ps1 -DisableHttp`. The server refuses the change unless HTTPS is genuinely active at that moment, so the settings page can never turn off both listeners and lock the dashboard out. Recovery procedure for a certificate that later breaks after HTTP was disabled is documented in the threat model's [Recovering from an HTTPS lockout](./docs/threat-model.md#recovering-from-an-https-lockout) section.
- Settings > General can now change the HTTP port directly from the dashboard (previously only available via `-ListenPrefix` at install time, and previously did not survive a plain service restart - see Fixed).
- Settings > General reorganized into three blocks: Inventory (stale threshold), Network (HTTP port, Enable HTTP), HTTPS (HTTPS port, Enable HTTPS).
- The Dashboard's Hardware and Software cards draw a visible border/background around each mini-chart (CPU models, RAM, Storage type, Top software), so it's clear at a glance which values belong to which chart.
- Dark theme for the dashboard. Follows the OS color scheme by default (`prefers-color-scheme`), with a manual toggle button next to the sidebar brand that overrides it and remembers the choice per browser (`localStorage`). An inline head script applies a saved preference before `styles.css` loads, so there's no flash of the wrong theme on first paint. All dashboard colors are theme-aware CSS custom properties: light background `#f8f9fa`, graphite body text `#2d3748`, borders `#e2e8f0`; dark background `#111827`, panels `#1f2937`, body text `#e2e8f0`, headings pinned to white, accent teal `#126f8f` in light / `#1c93bc` in dark.
- Body font stack leads with `Inter`/`Roboto` before falling back to `Segoe UI` (the fonts only apply if already installed locally - the dashboard still ships with no web-font/CDN dependency, so it keeps working on isolated networks). IP addresses, OS version/build strings, and certificate thumbprints render in a monospace stack (`JetBrains Mono` falling back to `Consolas`), matching the dashboard's existing use of Consolas for install-job output.
- A project icon and logo: a monitor containing a small org-chart/tree of connected nodes and a checkmark hub, in the app's accent teal. Used as the dashboard's browser-tab favicon (`server/dashboard/favicon.svg`), inlined with its full wordmark ("Windows Inventory" / "Lite") in the dashboard sidebar header - theme-aware, following the same CSS variables as the rest of the UI, so it stays correct through both OS dark mode and the manual toggle - and as the logo at the top of `README.md`/`README_RU.md` (`docs/images/logo.svg`). Every sidebar navigation item also has a matching flat line icon (dashboard grid, monitor, package, chip, document, bolt, archive box, gear, shield, lock).
- Built-in `--self-test` mode coverage extended: Windows reserved device names, constant-time comparison, and `ListenPrefix` port parsing.

### Changed

- Dashboard RAM chart now buckets at the sizes actually seen in the field (4/8/16 GB, with everything above lumped into one "32 GB+") instead of generic ranges.
- Dashboard Storage chart shows only SSD and HDD; disks with no recognizable type are left out instead of appearing as a third "Unknown" bar.
- The one dashboard nav tab with a verb-phrase name ("Change admin password") is now "Admin password", matching the noun-phrase, sentence-case style already used by every other tab. The sidebar's top-level section labels also previously mixed two different type styles (standalone entries at 14px sentence case, group headers at 11px uppercase letter-spaced); group headers now share the same 14px/sentence-case typography, keeping only a muted color as the visual cue that they aren't clickable.

### Fixed

- **CSV export (Clients, Software, Hardware, Licenses) was vulnerable to formula/DDE injection.** Exported fields include client-reported and free-text values (computer names, software titles, license comments); a value starting with `=`, `+`, `-`, or `@` is treated as a formula by Excel/Sheets when the file is opened (CWE-1236). Cells are now prefixed with a leading single quote when this applies, the standard mitigation - the visible value is unchanged, but it can no longer be parsed as a formula.
- `POST /api/v1/inventory` with a malformed JSON body returned a generic 500 instead of the 400 every other endpoint returns for the same problem. Now consistent.
- The client service's collection-failure catch block claimed "Windows Event Log contains the service failure envelope," but the block was empty - nothing was ever actually logged, so a persistently-failing agent reported nothing and left no trace anywhere. Now writes a real Warning entry to the Event Log, matching what the comment always claimed.
- Report filenames derived from a client-reported computer name could collide with a Windows reserved device name (`CON`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`) - reserved regardless of extension, so `CON.json` is just as blocked as `CON`. A computer reporting one of these names would have made every write to its own report file fail. `SanitizeFileName` now prefixes an underscore when the sanitized name (up to the first `.`) matches one, breaking the collision.
- Basic Auth credential comparison used `==`/`String.Equals`, which fails fast at the first mismatched byte - a timing side-channel that leaks how many leading characters of a guess were correct (CWE-208). Replaced with a constant-time comparison that always walks the full length of both inputs, applied to both the login check and the "current password" check when rotating the admin password. Both comparisons (username and password) are evaluated unconditionally rather than short-circuited, so the password check's timing can't leak whether the username alone was right.
- WinRM install/uninstall credentials no longer travel through the spawned `powershell.exe`'s command line. They're written to the child process's stdin instead and read there into a `PSCredential`, using the `-Credential` parameter `Install-ClientWinRM.ps1`/`Uninstall-ClientWinRM.ps1` already supported. Verified end-to-end against a stub WinRM script: the credential round-trips correctly, and a live process listing during the job confirmed no process command line contains the password anymore.
- The HTTP listener port previously only took effect through the `--prefix` argument baked into the Windows Service's own start command at install time; changing it from the dashboard worked until the next plain service restart or reboot, which silently reverted to the old port. Port is now always re-read from `server-config.json` at service startup, matching how every other dashboard-configurable setting already behaved.
- `Install-Server.ps1 -OpenFirewall` always opened port 8080 regardless of the actual configured HTTP port. Now opens a firewall rule for the real HTTP port, plus a separate rule for the HTTPS port when `-UseHttps` is set.
- **Found in a follow-up review of the dual-listener work above.** `POST /api/v1/server/settings` applied an HTTP-disable before attempting an HTTPS-enable in the same request. The dashboard's General Settings form always submits both fields together, so "turn HTTPS on and turn HTTP off" in one Save click would stop the (working) HTTP listener first; if the HTTPS bind then failed for any reason (port conflict, permission), the server was left with neither listener running until a service restart - precisely the outcome the endpoint's own safety check exists to prevent, just reached through a failed bind instead of a rejected request. HTTPS is now applied first, so a failed HTTPS bind leaves HTTP untouched.
- `Install-Server.ps1 -DisableHttp` only warned, and did not block, if the certificate backing an already-configured `-UseHttps` (reloaded from `server-config.json`, not supplied on that run) was no longer present in `LocalMachine\My` - deleted by something outside this tool between runs. A reinstall or update in that state would proceed with HTTP off and HTTPS unable to start, unreachable from the very first start. Now throws instead of warning when `-DisableHttp` is combined with a `-UseHttps` setup whose certificate can't actually be found in the store.

### Breaking

- Existing installs with HTTPS already enabled were serving it on the same port as HTTP. After upgrading, HTTPS moves to its own port (default `8443`) on the next service restart. Reconfigure firewall rules and any bookmarked `https://` URLs to use the new port, or set `-HttpsPort` to the old port explicitly during the next `Install-Server.ps1` run to keep it unchanged.

## [0.4.0]

Project versioning is now unified: client and server report the same project version instead of drifting independently (client was stuck at 0.1.0 while the server moved ahead).

This entry consolidates everything built in this release cycle — dashboard navigation, licenses, HTTPS/certificate management, and the new Dashboard overview page — into one version instead of the string of point releases (0.4.1 through 0.9.0) it actually shipped as internally. Only the net result is documented below.

### Added

- New `Dashboard` landing page (opens by default when the URL has no `#hash`; existing links like `#clients` still work): tile counts for Clients, Windows activated, Office activated, Stale, and Licenses, plus a separate Hardware card with computers-with-USB-storage and bar-chart breakdowns of the top CPU models, RAM size buckets, and storage type (SSD/HDD) across the fleet — plain CSS bars, no charting library.
- Dashboard navigation is now a vertical tree sidebar (Dashboard, Inventory: Clients/Software/Hardware, Licenses, Installation: Client actions/Client package, Settings: General/Certificate/Change admin password) instead of a horizontal tab bar, and stays pinned in place while the page content scrolls.
- Licenses can be linked to specific computers: a chip-style list on the license form supports manual entry, and selecting a Name that matches installed software auto-adds the computers that have it. The licenses table has a Computers column with an expandable list.
- The Software table has a License column linking to the matching license record when one already exists for that software name (one license commonly covers several installed versions, so the match is by name only, not name and version).
- Settings > General page: configurable stale threshold (`StaleHours`, default 48, was hardcoded) and the HTTPS on/off switch, via `GET/POST /api/v1/server/settings`.
- Certificate risk evaluation (`EvaluateCertificateRisks`): flags expired/not-yet-valid certificates, missing private key, missing Subject Alternative Name, and RSA keys under 2048 bits. Enabling HTTPS with a risky certificate returns `409` with the risk list unless the request acknowledges them (`acknowledgeRisks: true`).
- Certificate history log (`GET /api/v1/server/certificate/history`) recording every upload with its risks at the time, shown as a table on the Certificate page. `DELETE /api/v1/server/certificate/history/{id}` removes a single entry.
- `DELETE /api/v1/server/certificate` and a "Delete installed certificate" button remove the configured certificate from `LocalMachine\My`. If HTTPS was using it, HTTPS is turned off in the same action.
- Settings `Change admin password` page and `POST /api/v1/server/admin-password` endpoint. Doubles as first-time Basic Auth setup (no current password required while none is configured yet — the rest of the dashboard is equally open in that state); rotating an existing password still requires the current one. `GET /api/v1/server/admin-password` reports whether Basic Auth is configured yet, so the page can disable itself instead of failing on submit.

### Changed

- Certificate upload no longer enables HTTPS by itself. `POST /api/v1/server/certificate` only imports the PFX and records it as the configured certificate; turning HTTPS on or off is exclusively a Settings > General action, gated by the risk check above.
- Licenses table: clicking the Name expands the linked computers; Edit and Delete are separate, distinctly colored columns. Empty Version/License/Comment fields render as blank cells instead of "Unknown".
- The summary count cards, the search/filter box, and the "Generated: ..." inventory timestamp now show only on Clients, Software, and Hardware, where they're meaningful — not on Licenses, Client actions, Client package, or Settings. The timestamp and the server version badge both live in the sidebar footer now.
- Settings > General is split into separate blocks (Inventory, HTTPS) instead of one mixed grid.
- License form field widths rebalanced (Name/Version narrower, License wider, Comment adjusted) so license keys stop getting clipped.

### Fixed

- Installed-software `installDate` was collected as the raw Uninstall registry value (`YYYYMMDD`, e.g. `20260527`) instead of a readable date, in the compiled client and `Collect-WindowsInventoryLite.ps1`. Now reformatted to `dd.MM.yyyy`. The dashboard also reformats it defensively at render time, so hosts still running an older, not-yet-rebuilt client display correctly too instead of waiting for a fleet-wide redeploy.
- TLS handshake used `SslProtocols.None`, which some .NET Framework builds treat as "no protocols enabled" instead of "negotiate the best available" and reject with `ArgumentException` before any handshake data is exchanged — very likely why HTTPS refused every connection after a certificate was applied. Replaced with an explicit `SslProtocols.Tls12`.
- Connections (plain HTTP and HTTPS alike) had no read/write timeout, so a stalled handshake or a client that opens a socket and never sends anything could tie up a ThreadPool thread indefinitely. Added a 30-second socket timeout.
- `Install-Server.ps1` re-enabled HTTPS on every re-run once a certificate had ever been imported, even after HTTPS had since been turned off from Settings > General — it reloaded the saved certificate thumbprint and treated that reload as if a certificate had just been freshly supplied. Now only auto-implies `UseHttps` when a certificate is actually supplied on that specific run.
- `Install-Server.ps1` silently reset dashboard-only settings (`StaleHours`) to their defaults on every reinstall, since it wrote a brand-new config object containing only the fields it explicitly knew about. It now starts from whatever is already on disk and only overlays the fields it explicitly manages, so settings it doesn't know about survive a reinstall.
- Uploading a certificate while HTTPS was already active hot-swapped the live TLS certificate immediately with no risk check, unlike enabling HTTPS from Settings > General. The live listener now keeps serving its current certificate until the operator explicitly switches to a risky one from Settings > General; a risk-free upload still hot-swaps immediately.
- Deleting a license record didn't refresh the Software table, so its License button could keep pointing at a record that no longer existed until the next navigation.

## [0.3.0]

### Added

- HTTPS support: the server wraps accepted connections in `SslStream`, resolving the certificate from the `LocalMachine\My` store by thumbprint. `Install-Server.ps1` gained `-CertificateThumbprint`, `-CertificatePfxPath`, `-CertificatePfxPassword`, and `-UseHttps` to bind a certificate at install time. The new dashboard `Certificate` tab can import a PFX and switch the listener to it (or back to plain HTTP) without a service restart, through `GET/POST/DELETE /api/v1/server/certificate`.
- License inventory: a new dashboard `Licenses` tab manages a manually entered catalog (Name, Version, License, Comment) stored as `licenses.json` under the server data path, separate from the collected software inventory. Name and Version fields offer suggestions from already-seen installed software but accept free text. Backed by `GET/POST/PUT/DELETE /api/v1/licenses`.
- Built-in `--self-test` mode on the server executable that checks the hand-rolled HTTP header parser, WinRM target/IP-range expansion, ZIP archive builder, certificate thumbprint normalization, and license id parsing without adding a NuGet test framework. Covered by `tests/SelfTest.Tests.ps1` in CI.

### Changed

- `Install-Server.ps1`, `Install-Client.ps1`, and `Deploy-ClientGpo.ps1` now quote and escape every value placed in the `sc.exe binPath=` command line, closing a service command-line injection path through `ServerUrl`, `Token`, or paths containing quotes or spaces.
- `Install-Server.ps1` restricts `server-config.json` to Administrators and SYSTEM after writing it, since the file stores `WebPassword` and `Token` in plain text.
- `.env.example` variables renamed from the old `WINDOWS_SOFT_INVENTORY_*` prefix to `WINDOWS_INVENTORY_LITE_*` to match the project name.
- CI now runs every Pester test under `tests/` instead of only `ScriptSyntax.Tests.ps1`.

### Fixed

- `Install-Server.ps1` restricted `server-config.json`'s ACL using the literal account names `Administrators` and `SYSTEM`, which only resolve on English-locale Windows. On localized installs this threw `IdentityNotMappedException` from `AddAccessRule` and aborted the install. Now resolves both groups by well-known SID, which works regardless of the OS display language.

## [0.2.0]

### Added

- Client package tab in the dashboard. Shows package status (client exe versions, current CMD settings), lets you configure server URL, ingestion token, and reporting interval, and downloads the GPO package as a ZIP.
- `GET /api/v1/client-package` endpoint returns current package status as JSON: detected client exe versions and parsed CMD settings.
- `POST /api/v1/client-package/configure` endpoint writes `Install-ClientGpo.cmd` with the submitted server URL, token, and interval. Copies `Deploy-ClientGpo.ps1` into the package directory from the server install path if present.
- `GET /api/v1/client-package/download` endpoint streams the GPO package as a ZIP archive (`WindowsInventoryLiteGpoPackage.zip`). ZIP is built in-process using uncompressed PKZIP format without requiring .NET 4.5.
- `Install-Server.ps1` now copies `Deploy-ClientGpo.ps1` from the project `deploy/client/` directory into the server install path so the configure endpoint can include it in downloaded packages.

## [0.1.0]

Initial public release as Windows Inventory Lite. Previously an internal tool.

### Added

- Windows Inventory Lite client service. Runs on Windows 7, 8, 10, and 11. Collects OS details, Office version, activation facts, installed software, hardware specs (CPU, RAM, storage), USB storage presence, and the installed client version. Requires .NET 3.5 or later.
- Windows Inventory Lite server service. Receives client reports over HTTP, stores each report as a JSON file, and serves a built-in web dashboard. No IIS, SQL Server, or Node.js required. Requires .NET 3.5 or later.
- Web dashboard with four views: Clients, Software, Hardware, and Client actions. All views support column sorting and CSV export.
- Hardware view groups machines by CPU model, storage device, and RAM configuration.
- Client actions view runs install, update, and uninstall jobs through WinRM on a single host, a list, or an IPv4 range.
- Optional Basic Auth for the dashboard and web API.
- Optional shared ingestion token to restrict report submission.
- GPO deployment package with separate .NET 3.5 and .NET 4 client builds. The deploy script compares installed and packaged versions and skips up-to-date clients.
- Server and client installation scripts compatible with PowerShell 2.0 and later.
- Service command-line construction does not wrap paths without spaces in quotes, fixing service registration failure (sc.exe exit code 1639) on Windows 7 with PowerShell 2.0.
- Dashboard credentials and shared token stored in the server config file, not in the Windows Service `ImagePath` registry key.
- Request body limited to 16 MB and headers limited to 64 KB to bound memory use under load.
