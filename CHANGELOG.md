# Changelog

All notable changes to `hookspec` will be documented in this file.

## [1.0.1] - 2026-11-29

### Changed
- Excluded compiled test files (`dist/esm/test/`) from the published npm tarball via `.npmignore` for a smaller install footprint.
- Added reproducible verification benchmark results (42k–99k ops/sec across 7 HMAC providers) and CI status badge to `README.md`.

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
