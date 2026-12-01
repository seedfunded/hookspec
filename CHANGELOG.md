# Changelog

All notable changes to `hookspec` will be documented in this file.

## [1.2.0] - 2026-12-01

### Added
- **First-class Standard Webhooks adapter (`standard`):** Dedicated provider with `openai`, `supabase`, and `polar` aliases emitting `webhook-id`, `webhook-timestamp`, and `webhook-signature` headers plus OpenAI (`response.completed`, `batch.completed`) and Supabase (`supabase.insert`) fixtures (13 canonical providers total).
- **`createWebhookHandler()`:** Zero-dependency Web Standard `(request: Request) => Promise<Response>` wrapper for Next.js App Router, Hono, Cloudflare Workers, Bun, and Deno combining raw-body verification, key rotation, automatic `IdempotencyGuard` deduplication, and safe HTTP 400 responses.
- **Declarative multi-endpoint CI runner (`hookspec init` & `hookspec test`):** Run chaos suites across all endpoints defined in `hookspec.config.json` with `${ENV_VAR}` secret expansion and combined JUnit XML / JSON reporting.
- **`raw-body-whitespace` chaos scenario:** Sends validly signed, non-canonical formatted JSON to catch handlers that verify `JSON.stringify(req.body)` instead of raw request bytes.

### Security
- **Fail-closed secret validation:** Empty or whitespace-only secrets now strictly return `INVALID_KEY` (and throw on `signWebhook`) across all providers to prevent fail-open misconfigurations when environment variables are unset.

## [1.1.0] - 2026-11-30

### Added
- **4 new webhook providers (8 → 12 total):** **Paddle Billing**, **Lemon Squeezy**, **Vercel**, and **GitLab**, plus `standard` and `polar` aliases.
- **Auto-provider detection:** `detectProvider(headers)` helper and `hookspec verify auto` CLI support.
- **Pluggable idempotency guard:** `createIdempotencyGuard` + `MemoryIdempotencyStore` (and `IdempotencyStore` interface for Redis/Postgres/Upstash) with atomic concurrency locking and automatic release on error.
- **Production chaos upgrades:** `concurrent-duplicate` scenario and `--max-latency <ms>` SLA gate.

## [1.0.1] - 2026-11-29

### Changed
- Excluded compiled test files (`dist/esm/test/`) from the published npm tarball for a smaller install footprint (58.5 kB).
- Added reproducible verification benchmark results to `README.md`.

### Added
- Multi-byte UTF-8 and emoji payload verification tests across all HMAC providers.
- Twilio JSON webhook `bodySHA256` integrity test coverage.
- CommonJS `require('hookspec')` runtime parity test.

## [1.0.0] - 2026-11-29

### Added
- Zero-dependency Web Crypto signing and constant-time verification engine (`crypto.subtle`) compatible with Node 20+, Bun, Deno, Cloudflare Workers, and Edge runtimes.
- 8 provider-accurate adapters verified against official test vectors: **Stripe**, **GitHub**, **Shopify**, **Slack**, **Svix / Clerk / Resend**, **Linear**, **Twilio**, and **Discord** (Ed25519).
- Automated Chaos & Idempotency test runner (`runChaosSuite`), local header-redacting `record` / `replay`, CLI (`npx hookspec`), and reusable composite GitHub Action (`action.yml`).
