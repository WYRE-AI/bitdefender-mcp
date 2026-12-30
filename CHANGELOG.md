# Changelog

All notable changes to this project will be documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

Per-version release notes for tagged releases are published on the [GitHub Releases page](https://github.com/WYRE-AI/bitdefender-mcp/releases) - `semantic-release` generates them from commit history at release time.

## [Unreleased]

### Changed

- Raise `engines.node` from `>=20.0.0` to `^20.19.0 || >=22.12.0` to match Vite 7.3.8 (drops declared support for Node 20.0–20.18).

### Security

- Require a valid S2S signature on HTTP `/mcp` requests and reject missing or placeholder secrets and unknown `AUTH_MODE` values at startup. Local development without a secret requires `MCP_ALLOW_INSECURE_DEV=1` and binds only to `127.0.0.1`.

- Upgraded both Dockerfile stages from EOL `node:20-alpine` to pinned `node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33` (Node 26.15.1 avoids CVE-2026-143945 in the new Node 26 image).
- Bump vite to 7.3.8 (via vitest ^3.2.7) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).
- **`cross-spawn` updated to 7.1.2**, which fixes command injection when spawning batch files on Windows
  (critical). It is a transitive dependency; `npm audit fix` moved it (#12).
- **The `zod` override lifted from 4.3.6 to `^4.6.6`** (resolves 4.6.7), which fixes "Zod can exhaust memory while
  validating oversized constrained collections" (affects versions below 4.6.6). The old pin also kept
  `@modelcontextprotocol/sdk` and `zod-to-json-schema` on the affected version (#12).

### Fixed

- **The HTTP transport no longer exits on a malformed request (WYREAI-741).** The request
  target was parsed against the client-supplied `Host` header, and a value that does not parse
  (or a target such as `//`) threw inside the request listener before authentication. The
  target is now parsed against a fixed base, so `Host` is no longer consulted, and a target
  that still cannot be parsed gets a `400` JSON response while the server keeps running.

- **Rate-limited requests are retried once and say how long to wait.** A rate-limited call
  (HTTP 429 with JSON-RPC error `-32003`, or a 503 with `Retry-After`) is retried once when
  GravityZone sends a `Retry-After` of at most 10 s, after waiting that long; each attempt gets
  its own timeout. With no `Retry-After`, or a longer one, the error is returned at once (no
  invented backoff). The error says `Try again in N s.` (1 s when GravityZone sends no
  `Retry-After`), and `BitdefenderRateLimitError.retryAfterSeconds` holds the same N. A
  `-32003` inside a 2xx envelope is also reported as a rate limit, and a final 503 that carries
  `Retry-After` keeps the wait in its error, as `Try again in N s.` and as
  `BitdefenderApiError.retryAfterSeconds`.

### Added

- Initial v1 release: 10 read-only tools covering endpoint/network inventory (endpoints, managed-endpoint detail, custom groups, network inventory items, scan tasks), security policies, the account-wide malware-hash Blocklist, and scheduled/instant reports. HTTP Basic authentication (API key as username, empty password) against Bitdefender GravityZone's **JSON-RPC 2.0** API - a new call shape for this catalog (every other Conduit sidecar calls REST). See README's Authentication and Scope sections for the full accounting of excluded mutating methods and the credential-scope finding (a GravityZone API key is scoped per API area, not per method).
- Read-only incident and quarantine tools contributed by Adrian Waterfall (@AdrianCititec) in #5: `bitdefender_list_incidents` and `bitdefender_get_incident` (Incidents API v1.2, with filters, date-pair validation, and pagination) and `bitdefender_list_quarantine_items` (quarantine/computers v1.0).
- `BITDEFENDER_MAX_UPSTREAM_BYTES` setting. Default 16 MiB, ceiling 128 MiB; missing, blank, invalid, or non-positive values fall back to the default.

### Changed

- Upstream responses are now capped and streamed through `readBoundedText`. Responses above the limit fail with `BitdefenderApiError`. Invalid JSON now raises `BitdefenderApiError`.
- HTTP 403 messages now use Control Center area names (for example "Incidents" and "Quarantine").
- `BitdefenderApiArea` now includes `quarantine/computers`. `BitdefenderApiVersion` is added. Incident and quarantine types are exported.
- Release images are now signed with cosign keyless signing (Sigstore, GitHub OIDC), by digest. The release workflow pin moves to `WYRE-AI/reusable-workflows@4c8ca03`, and the caller grants `actions: read` where it was missing. See "Verifying the image" in the README.
- Every tool now carries read-only annotations by default (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`), exported as `READ_ONLY_ANNOTATIONS` from `src/tools/index.ts`. A tool that sets its own `annotations` keeps them, so any future tool that changes data must declare its own.
