# Changelog

All notable changes to `hookspec` will be documented in this file.

## [1.3.0] - 2026-12-02

### Security
- **Fail-closed request adapters:** `verifyWebRequest`, `verifyNodeRequest`, and `createWebhookHandler` now enforce fail-closed empty-secret checks (`INVALID_KEY`), preventing misconfigured env vars from bypassing verification.
- **OOM DoS protection (`maxBodyBytes`):** Added streaming byte-limit enforcement (default 1 MiB) across `verifyWebRequest`, `createWebhookHandler` (returns `413 Payload Too Large`), `readRawBody()`, and `startRecorder` (default 5 MiB).
- **Method restriction:** `createWebhookHandler` now rejects non-`POST` requests with `405 Method Not Allowed` (`Allow: POST`).
- **Discord replay-window hardening:** Rejects non-numeric `X-Signature-Timestamp` values with `INVALID_TIMESTAMP` when `toleranceSeconds > 0`.
- **Twilio JSON integrity:** Enforces required `bodySHA256` query parameter verification on non-form JSON payloads and returns `signed.url` from `signWebhook('twilio', ...)`.
- **Recorder secret redaction & forwarding fix:** Redacts `x-gitlab-token` when writing fixtures to disk while forwarding unmodified non-hop-by-hop headers to `--forward`.
- **Bounded memory store:** Added `maxEntries` cap (default `10,000` with oldest-entry eviction) to `MemoryIdempotencyStore`.

### Added
- **`readRawBody(req, { maxBytes })`:** Zero-dependency Node.js stream reader with built-in `PayloadTooLargeError` protection.
- **`hookspec doctor` & `diagnoseChaosReport()`:** Runs chaos diagnostics and prints exact root-cause remediation advice for every failed check.

### Fixed
- Fixed CommonJS subpath `"require"` targets for `hookspec/chaos` and `hookspec/fixtures` in `package.json`.
- Deduplicated Standard Webhooks (`svix` and `standard`) verification logic into a shared `standard-base.ts` module.

## [1.2.0] - 2026-12-01

### Added
- Dedicated Standard Webhooks adapter (`standard` / `openai` / `supabase` / `polar`), `createWebhookHandler()`, declarative `hookspec.config.json` CI runner (`hookspec init` & `hookspec test`), `raw-body-whitespace` chaos scenario, and fail-closed `INVALID_KEY` checks.

## [1.1.0] - 2026-11-30

### Added
- 4 new providers (Paddle Billing, Lemon Squeezy, Vercel, GitLab), `detectProvider(headers)` / `verify auto`, pluggable `createIdempotencyGuard`, `concurrent-duplicate` race chaos, and `--max-latency` SLA gate.

## [1.0.1] - 2026-11-29

### Changed
- Excluded compiled test files from npm tarball, added UTF-8/Twilio JSON/CommonJS tests and benchmarks.

## [1.0.0] - 2026-11-29

### Added
- Initial zero-dependency Web Crypto webhook signer, verifier, chaos simulator, local recorder/replay proxy, CLI, and reusable GitHub Action.
