# Project State

> Verified snapshot of what is **actually implemented** in `hookspec`. Do not list planned or unimplemented features here — track those in `docs/ROADMAP.md`.

**Current Version:** `1.5.0` (verified in `package.json` and `src/cli.ts`)  
**Runtime Requirements:** Node.js `>= 20.0.0`, zero runtime dependencies (`"dependencies": {}`), Web Crypto API (`crypto.subtle`)  
**Build Targets:** Dual ESM (`dist/esm`) and CommonJS (`dist/cjs`) with TypeScript declarations (`.d.ts`)

## Implemented Capabilities

### 1. Multi-Provider Signing & Verification (`src/providers/`, `src/crypto.ts`)
- **13 built-in canonical providers** registered in `BUILTIN_PROVIDERS` / `defaultRegistry`:
  - HMAC-SHA256 / HMAC-SHA1 via `defineHmacProvider`: `github`, `shopify`, `lemonsqueezy`, `vercel`.
  - Custom timestamped / multi-sig / specialized schemes: `stripe`, `paddle`, `slack`, `svix` (aliases: `clerk`, `resend`), `standard` (aliases: `openai`, `supabase`, `polar`), `linear`, `twilio` (form-encoded + JSON `bodySHA256`), `discord` (Ed25519 asymmetric), `gitlab` (constant-time `X-Gitlab-Token`).
- **Extensible provider registry:** `createRegistry()`, `defaultRegistry`, `registerProvider()`, `unregisterProvider()`, `getProvider()`, `listProviders()`, and dynamic `detectProvider(headers)`.
- **Cryptographic & timestamp primitives (`src/crypto.ts`):** Constant-time `timingSafeEqual` / `timingSafeEqualStrings`, `normalizeSecrets()`, `assertValidSignSecret()`, `validateTimestamp()` (with Unix ms-vs-seconds mismatch hint), and `generateEd25519KeyPair()`.

### 2. Request Adapters & Drop-In Handlers (`src/adapters/`, `src/handler/`)
- **Adapters:** `verifyWebRequest()` (Web Fetch `Request`, bounded 1 MiB default via `readBoundedWebBody`), `verifyNodeRequest()`, and `readRawBody()` (bounded `node:stream` reader throwing `PayloadTooLargeError`).
- **Handlers:**
  - `createWebhookHandler()` — Web Fetch `(Request) => Promise<Response>` with POST-only (405), `maxBodyBytes` (413), fail-closed verification (400), declarative `on` event routing with `'*'` wildcard + `extractEventName()`, and optional two-phase idempotency.
  - `createNodeWebhookHandler()` — Node.js `(IncomingMessage, ServerResponse) => Promise<void>` for `node:http`, Express, Fastify, and Koa.

### 3. Two-Phase Lease Idempotency (`src/idempotency/index.ts`)
- `createIdempotencyGuard()` with short processing lease (`leaseSeconds`, default 30s) and long completion TTL (`ttlSeconds`, default 24h) for crash recovery.
- `MemoryIdempotencyStore` with bounded `maxEntries` cap and oldest-entry eviction; pluggable `IdempotencyStore` interface for Redis/Postgres.

### 4. Fixtures, Chaos Testing, Doctor & Config Runner (`src/fixtures/`, `src/chaos/`, `src/config/`)
- `createWebhookFixture()` & `listEvents()` for all 13 built-in providers plus custom registered `adapter.fixtures`.
- `runChaosSuite()` with 11 scenarios (`valid`, `raw-body-whitespace`, `invalid-signature`, `wrong-secret`, `tampered-body`, `missing-signature`, `expired-timestamp`, `duplicate`, `concurrent-duplicate`, `out-of-order`, `retry-backoff`), latency SLA (`maxLatencyMs`), `formatChaosReport()`, `formatChaosJUnitXml()`, and `diagnoseChaosReport()`.
- `testWebhookHandler()` for zero-socket, in-process chaos testing against Fetch-compatible handlers.
- `loadHookspecConfig()`, `interpolateEnv()`, and `runConfigTests()` with `--filter` support.

### 5. Local Recorder & Replay (`src/recorder/index.ts`)
- `startRecorder()` — local HTTP capture proxy on `127.0.0.1` writing redacted JSON fixtures (redacting `authorization`, `cookie`, `set-cookie`, `proxy-authorization`, `x-api-key`, `x-gitlab-token`), preserving non-UTF-8 bytes via `bodyBase64`, with optional `--forward` (`redirect: 'manual'`).
- `replayFixtures()` — replays single fixture files or directories with optional `--resign`.

### 6. CLI & GitHub Action (`src/cli.ts`, `action.yml`)
- Commands: `init`, `test`, `doctor`, `send`, `chaos`, `sign`, `verify`, `record`, `replay`, `list`, `keygen`.
- `action.yml`: Composite GitHub Action running `hookspec chaos` in CI.
- CI/Automation: `.github/workflows/ci.yml` (Ubuntu, macOS, Windows × Node 20, 22, 24) and `.github/dependabot.yml` (weekly `npm` + `github-actions`).

## Current Limitations (Verified)

- See `docs/KNOWN_ISSUES.md` for active issues and caveats tracked for resolution.
