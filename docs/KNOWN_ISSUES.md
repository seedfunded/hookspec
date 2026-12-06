# Known Issues & Tracked Technical Debt

Track verified unresolved issues, environment caveats, and active technical debt here. Resolved issues are moved to the Resolved section rather than silently erased.

## Active Issues

### 1. GitHub Actions v4 Node 20 runner deprecation warning in `.github/workflows/ci.yml`
- **Status:** Open (low priority; Dependabot `github-actions` is configured in `.github/dependabot.yml`)
- **Evidence:** `.github/workflows/ci.yml` currently references `actions/checkout@v4` and `actions/setup-node@v4`, which emit a Node 20 runner deprecation notice on GitHub-hosted runners.
- **Impact:** Low — CI still executes cleanly; upgrading to the latest major action versions can be handled via Dependabot PRs or a dedicated CI bump after verifying runner compatibility.

## Environment Caveats

### Sandbox `EPERM` on `127.0.0.1` TCP bind
- **Scope:** Restricted AI execution sandboxes only (does not affect local macOS/Linux/Windows terminals or GitHub Actions).
- **Evidence:** The 4 integration tests that call `server.listen(..., '127.0.0.1')` (`src/test/chaos-and-recorder.test.ts` ×3, `src/test/v13-audit.test.ts` ×1) fail with `listen EPERM: operation not permitted 127.0.0.1` in network-restricted sandboxes. All other 52 tests (including `testWebhookHandler` in-process chaos tests and `hardening.test.ts`) run without TCP sockets.

## Recently Resolved (2026-12-07 — Phase 2 Hardening)

- **Silent false-positive on unknown chaos scenarios:** Resolved in `src/chaos/index.ts` (`ALL_CHAOS_SCENARIOS`, `isValidChaosScenario`) and `src/config/index.ts` (`loadHookspecConfig`). Verified by `src/test/hardening.test.ts`.
- **`createNodeWebhookHandler` error safety, `Content-Length` pre-check & Twilio URL reconstruction:** Resolved in `src/handler/index.ts` via shared `dispatchVerifiedWebhook()`, `onError` hook, safe 500 fallback, `Content-Length` 413 pre-check, and `reconstructNodeUrl()`. Verified by `src/test/hardening.test.ts`.
- **Missing `redirect: 'manual'` in `replayFixtures` and `cli.ts` `send`:** Resolved in `src/recorder/index.ts` and `src/cli.ts`.
- **GitHub Action (`action.yml`) shell interpolation & missing `config` mode:** Resolved in `action.yml` by binding all inputs through `env:` variables and adding optional `config`/`filter` inputs for `hookspec test`.
- **Outdated `SECURITY.md` and `examples/`:** Updated `SECURITY.md`, `examples/express-webhook.ts`, and `examples/nextjs-route.ts` to match current verified behavior.
