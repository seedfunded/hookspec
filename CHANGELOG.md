# Changelog

All notable changes to `hookspec` will be documented in this file.

## [1.4.0] - 2026-12-05

### Added
- **Two-phase lease-then-commit idempotency:** `IdempotencyStore` now supports optional `commit(key, ttlSeconds)` and `createIdempotencyGuard({ leaseSeconds: 30, ttlSeconds: 86400 })`. In-flight deliveries hold a short processing lease and promote to `done` on completion—preventing mid-handler process crashes/SIGKILLs from silently dropping events for 24 hours.
- **Lossless raw-byte recording & replay:** `startRecorder` stores `bodyBase64` whenever incoming payloads contain non-UTF-8 bytes so `replayFixtures` replays exact raw bytes without corruption.
- **Safer & more ergonomic CLI:** Added `HOOKSPEC_SECRET` environment variable fallback (avoiding shell history leaks), `--data -` stdin payload piping, and `hookspec test --filter <name>` + per-endpoint `timeoutMs` in `hookspec.config.json`.

### Fixed
- Propagated `signed.url` (e.g., Twilio JSON `?bodySHA256=...`) across `runChaosSuite`, `hookspec send`, and `hookspec sign --curl`.
- Cleaned duplicate import snippet and updated CLI/SDK documentation in `README.md`.

## [1.3.0] - 2026-12-02

### Security
- Fail-closed empty-secret checks (`INVALID_KEY`) across `verifyWebRequest`, `verifyNodeRequest`, and `createWebhookHandler`.
- Streaming `maxBodyBytes` DoS protection (`413 Payload Too Large`) + POST-only (`405 Method Not Allowed`), Discord non-numeric timestamp rejection, Twilio JSON `bodySHA256` enforcement, Recorder `x-gitlab-token` redaction + unredacted forwarding + `closeAllConnections()`, and bounded `MemoryIdempotencyStore` (`maxEntries`).

### Added
- `readRawBody(req, { maxBytes })` Node.js stream helper and `hookspec doctor` / `diagnoseChaosReport()`.

### Fixed
- Fixed CommonJS subpath `"require"` targets for `hookspec/chaos` and `hookspec/fixtures`, and deduplicated `svix`/`standard` into `standard-base.ts`.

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
