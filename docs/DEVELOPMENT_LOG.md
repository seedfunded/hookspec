# Development Log

Concise cumulative record of major engineering sessions and architectural milestones.

## 2026-12-07 — Phase 1 (Safeguards) & Phase 2 (Hardening Transformation)
- **Baseline:** Clean working tree at `21df5ab` (`v1.5.0` + Dependabot).
- **Phase 1 — Permanent safeguards established:**
  - Created `AGENTS.md`, `docs/PROJECT_STATE.md`, `docs/ARCHITECTURE.md`, `docs/decisions/0001–0003`, `docs/ROADMAP.md`, `docs/DEVELOPMENT_LOG.md`, and `docs/KNOWN_ISSUES.md`.
  - Added zero-dependency `scripts/check-integrity.mjs` (`npm run check`) and wired it into `.github/workflows/ci.yml`.
- **Phase 2 — Verified engineering improvements:**
  - **Fail-fast chaos & config validation:** Added `ALL_CHAOS_SCENARIOS`, `isValidChaosScenario`, and strict scenario/provider/JSON validation in `src/chaos/index.ts` and `src/config/index.ts` (eliminating silent false-positive passes on scenario typos).
  - **Unified & hardened handlers (`src/handler/index.ts`):** Extracted shared `dispatchVerifiedWebhook()` (removing ~60 lines of duplicated logic between Web and Node handlers), added `onError` + safe 500 fallback (after releasing idempotency leases), added `Content-Length` 413 pre-check and `reconstructNodeUrl()` (Twilio parity) in `createNodeWebhookHandler`, and added Lemon Squeezy (`meta.webhook_id`) and Twilio (`MessageSid`/`SmsSid`/`CallSid`) default idempotency keys.
  - **SSRF redirect parity:** Added `redirect: 'manual'` to `replayFixtures` (`src/recorder/index.ts`) and `hookspec send` (`src/cli.ts`).
  - **GitHub Action hardening (`action.yml`):** Bound all `${{ inputs.* }}` via `env:` variables (preventing bash script injection) and added optional multi-endpoint `config`/`filter` mode (`hookspec test`).
  - **Docs & examples sync:** Updated `SECURITY.md`, `examples/express-webhook.ts`, and `examples/nextjs-route.ts`.
  - **Tests & verification:** Added `src/test/hardening.test.ts` (4 new tests). Verified `npm run typecheck` (0 errors), `npm run build` (ESM + CJS clean), `npm run check` (PASSED), and `node scripts/run-tests.mjs` (52/52 non-socket tests passed across 9 suites; 4 existing `127.0.0.1` TCP bind tests blocked by sandbox `EPERM` — verify full 56/56 on local Mac terminal).

## 2026-12-05 — v1.5.0 Architecture & Security Upgrade + Dependabot
- Added `ProviderRegistry` (`createRegistry`, `registerProvider`, `unregisterProvider`), `defineHmacProvider`, `validateTimestamp`, declarative `on` event routing, `createNodeWebhookHandler`, and in-process `testWebhookHandler`.
- Enforced direct fail-closed `normalizeSecrets()` on all adapters, rejected duplicate Stripe/Paddle timestamps, and added `redirect: 'manual'` to `chaos` and `recorder --forward`.
- Added `.github/dependabot.yml` for weekly `npm` and `github-actions` updates.
- Verified 52/52 tests across 8 suites on macOS terminal.
