# Changelog

All notable changes to `hookspec` will be documented in this file.

## [1.1.0] - 2026-11-30

### Added
- **4 new webhook providers (8 → 12 total):** **Paddle Billing** (`Paddle-Signature: ts=...;h1=...` with replay tolerance & rotation), **Lemon Squeezy** (`X-Signature` HMAC-SHA256), **Vercel** (`x-vercel-signature` HMAC-SHA1), and **GitLab** (`X-Gitlab-Token`), plus `standard` and `polar` aliases on Standard Webhooks (`svix`).
- **Auto-provider detection:** `detectProvider(headers)` helper and `hookspec verify auto` CLI support.
- **Pluggable idempotency guard:** `createIdempotencyGuard` + `MemoryIdempotencyStore` (and `IdempotencyStore` interface for Redis/Postgres/Upstash) with atomic concurrency locking and automatic release on error.
- **Production chaos upgrades:** `concurrent-duplicate` scenario (fires simultaneous identical deliveries to catch race conditions and HTTP 500 unique-constraint crashes) and `--max-latency <ms>` SLA gate (also exposed in `action.yml`).

## [1.0.1] - 2026-11-29

### Changed
- Excluded compiled test files (`dist/esm/test/`) from the published npm tarball for a smaller install footprint (58.5 kB).
- Added reproducible verification benchmark results (42k–99k ops/sec across 7 HMAC providers) to `README.md`.

### Added
- Multi-byte UTF-8 and emoji payload verification tests across all HMAC providers.
- Twilio JSON webhook `bodySHA256` integrity test coverage.
- CommonJS `require('hookspec')` runtime parity test.

## [1.0.0] - 2026-11-29

### Added
- Zero-dependency Web Crypto signing and constant-time verification engine (`crypto.subtle`) compatible with Node 20+, Bun, Deno, Cloudflare Workers, and Edge runtimes.
- 8 provider-accurate adapters verified against official test vectors: **Stripe**, **GitHub**, **Shopify**, **Slack**, **Svix / Clerk / Resend** (including Standard Webhooks `webhook-*` headers), **Linear**, **Twilio**, and **Discord** (Ed25519).
- Zero-downtime multi-secret key rotation and configurable replay-window enforcement.
- Drop-in `verifyWebRequest` and `verifyNodeRequest` adapters.
- Built-in realistic event fixtures (`createWebhookFixture`, `listEvents`).
- Automated Chaos & Idempotency test runner (`runChaosSuite`) with terminal, JSON, and JUnit XML reporters.
- Local webhook capture proxy (`record`) with automatic sensitive header redaction and deterministic `replay` with optional re-signing.
- Zero-dependency CLI (`hookspec send`, `chaos`, `sign`, `verify`, `record`, `replay`, `list`, `keygen`).
- Reusable composite GitHub Action (`action.yml`).
