## [Unreleased]

## [3.4.1] - 2026-12-25

- Simplify sensitive-key guard in `redaction/telemetry.go` to satisfy `staticcheck` QF1001 (`golangci-lint`).

## [3.4.0] - 2026-12-25

- Expand telemetry privacy redaction to cover connection strings, provider tokens, PEM private keys, valid US SSNs, and acronym/camelCase/multi-segment sensitive keys, redacting before enforcing the 256 KiB output budget.
- Attach goroutine count on exception captures, bound suppression tracker memory with LRU eviction, and delegate `Unwrap()`, `Flush()`, and `Hijack()` on the HTTP status recorder.

## [3.3.0] - 2026-12-13

- Add server-side security decisions with an identity-free mode. Redact security source secrets and reference keys in telemetry.

## [3.2.0] - 2026-11-25

- Add exact-key privacy options for capture and relays. Validate browser resource observations before retaining them.

## [3.1.4] - 2026-11-15

- Record fixed local configuration failure codes without invoking application error renderers, preventing a secondary diagnostic panic and unbounded sensitive error retention. Preserve the Diagnostics API and retry policy.

- Preserve invalid-return fallback when optional evidence is both malformed and oversized; cover mixed evidence fields with the shared hook-budget corpus.

- Preserve application `beforeSend` redaction when optional exception evidence exceeds the combined 32 KiB UTF-8 JSON limit. Reduce optional evidence before invalid-return fallback, retain the replacement primary and ordinary custom context, and remove a related typed reference. Exact-boundary and malformed-return regressions cover the unchanged receiving contract.


## [3.1.3] - 2026-11-15

- Align installation, initialization, integrations, first-event verification and configuration documentation with the shared SDK pattern. Keep credentials, delivery modes and runtime lifecycle requirements explicit.
- Runtime APIs and capture behavior are unchanged; this patch updates distributed documentation and package version metadata.


## [3.1.2] - 2026-11-09

- Redact standalone organisation invitation and ownership-transfer credentials from free text before retention or transport, using the shared 27-case privacy corpus. Preserve capture APIs, event schemas and supported platform floors.
- Existing installations adopt this protection when explicitly upgraded.

## [3.1.1] - 2026-11-06

- Preserve native error/err/exception fields in slog and zap error records through exception capture. Serialized zerolog records remain logs; native throw location/identity cannot be reconstructed from JSON.
- Existing event schemas remain compatible; complete exception inputs may create new future fingerprints. Consumer installations require an explicit upgrade.

## [3.1.0] - 2026-11-01

- Release 3.1.0 evidence with canonical owned hook validation,
  native cause/join snapshots on the existing bounded renderer, explicit capture
  provenance, per-destination proof and legacy-compatible ACK downgrade.
- Bound native config/ACK replies and final request bytes; retain finalized tails
  without repeating hooks and preserve the latest primary after optional privacy failure.
- Correct active-path redaction so repeated maps/empty slices remain valid data while
  actual cycles stay bounded. Preserve local-file policy/probe polling and require
  an explicit reader pin for local evidence support.
- Add revocable native operation contexts, opt-in explicit recovery with charged bounded
  receipts, and a hook-free bounded panic path used by all existing middleware.
- Preserve canonical browser evidence/context, negotiate existing ACK support, split
  final server-credential bytes and require complete acceptance for private spool markers.
- Compile bounded custom privacy patterns once per protection operation instead of
  per text value; keep policy state local and preserve literal-field matching.
- Add evidence-off/on allocation, capture-time and queue-pressure comparisons, and
  clean installation of deterministic unpublished module archives on supported runtimes.
- Runtime, module-consumer and release checks passed before publication.


## [3.0.1] - 2026-09-26

### Fixed

- Release sender ownership before reporting flush completion so a following explicit flush can acquire it.
- Accept HTTP-date retry hints and reject oversized ingestion responses instead of accepting a truncated acknowledgement.
- Bound numeric HTTP retry hints before duration conversion to prevent overflow; preserve safe fallback for invalid hints.

- Require a valid canonical acknowledgement from built-in HTTP delivery; retain the full batch and back off for missing or malformed responses. Preserve bodyless file and explicit custom transport compatibility.
- Cap transport retry hints at five minutes before scheduling retries, including custom transport results.

## [3.0.0] - 2026-09-25

### Changed

- Prepare the v3 module path for bounded, nonblocking capture: reject filtered logs and requests before payload work, cap queued and in-flight events and suppression state, prioritize exceptions, and report queue pressure in one aggregate.
- Run `BeforeSend`, transport, remote configuration, and local file setup away from automatic capture callers. A new client begins with a restrictive policy until its first remote response; explicit `Flush` has a finite wait budget. See `MIGRATION-3.0.md`.
- Contain custom transport and remote-config callback panics inside background delivery, preserving retry ownership and restrictive policy without terminating the host process.
- Reject an all-ERROR full queue before calling application error renderers; preserve exception and 5xx request priority over queued warnings, including after retry restoration.

## [2.0.0] - 2026-09-21

- Publish the v2 module path `github.com/debugbundle/debugbundle-go/v2` with a native `telemetry-privacy-v1` baseline for context, hooks, buffering, transport, and browser relay. Mandatory known-secret protection cannot be disabled by custom field rules. Existing v1 imports and tags remain unchanged; update imports and review replacement-style `RedactFields` rules when adopting v2.

## [1.4.0] - 2026-09-12

### Changed

- License first-party SDK code under Apache-2.0 and ship consistent package licensing metadata and license text.

## [1.3.0] - 2026-07-28

### Added

- Added the universal `BeforeSend` event hook and canonical object wrapping for scalar/list probe values.
- Added direct HTTP transport and remote-configuration coverage for acknowledgement and policy behavior.
- Enforce at least 80% statement coverage for every publishable Go source file;
  standalone example applications remain smoke fixtures rather than library
  coverage inputs.

### Fixed

- Prevent event-ID entropy failures from escaping through `crypto/rand.Read`,
  and preserve a failing Gin panic request as an error-status request event.
- Reconcile connected ingestion acknowledgements per event, retaining only retryable rejections and withholding delivery health when no event was accepted.
- Prevent redaction from panicking when application context contains a Go array; arrays are now traversed safely without applying slice-only pointer cycle detection.

## [1.2.0] - 2026-07-17

### Added

- Corrected the semantic release line for browser-relay analytics support. Relay handlers accept credential-free `analytics_event` envelopes while preserving only the required analytics correlation fields and stripping browser-supplied credentials.

## [1.1.2] - 2026-07-17

### Added

- Added browser-relay support for `analytics_event` envelopes, preserving only the analytics correlation fields needed for aggregation while continuing to strip browser-supplied credentials.

## [1.1.1] - 2026-06-19

### Fixed

- Normalized canonical event-envelope emission so custom app context now stays in envelope `context`, request events avoid legacy payload extras, and installed projects stop tripping malformed ingestion rejects after upgrade.

## [1.1.0] - 2026-06-08

### Added

- Added path-scoped immediate client-error incident promotion support in the remote capture-policy handling so explicitly configured `4xx` routes can emit standalone `request_event` incident signals without widening the status globally.

### Changed

- Unpromoted client-error request telemetry now remains context-only under repeated traffic, while `5xx` handling and explicitly promoted client-error behavior are preserved.

## [1.0.0] - 2026-05-31

### Changed

- Marked the first stable Go SDK release after the client, relay, and tagged-module smoke paths settled across the full support matrix.

## [0.1.2] - 2026-05-29

### Fixed

- Added `OPTIONS /debugbundle/browser` preflight handling and matching CORS headers for explicitly allowed split-host browser relay traffic.

### Added

- Initial Go SDK repository scaffold under `sdks/debugbundle-go`.
- Core client, redaction, HTTP and local file transport, request capture middleware, browser relay handler, and `log/slog` integration.
- Remote config fetch + polling, capture-policy enforcement, remote probe activation, and request-scoped trigger-token support.
- Remote-config polling now keeps cached state and schedules fallback retries after poll failures.
- File transport now writes contract-aligned event arrays with service-based filenames, and relay durable mode now spools, forwards, and marks delivered batches.
- Optional `debugbundlezap` core wrapper and `debugbundlezerolog` level-writer integration for structured logger capture.
- CI now validates supported Go version lanes, race tests, module listing, and golangci-lint.
- Relay coverage now vendors the shared browser relay compliance fixture matrix and enforces the canonical browser relay schema, credential stripping, and delivery behavior.
- README and buildable example programs now cover `net/http`, Gin, Echo, browser relay, logging, probes, privacy defaults, and local-only versus connected usage.
- Added `make smoke-module` and a tagged GitHub release workflow for publishable-module validation and release creation.
