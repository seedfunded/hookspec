# Roadmap

> Pending and future priorities for `hookspec`. Completed items are tracked in `docs/PROJECT_STATE.md` and `docs/DEVELOPMENT_LOG.md`.

## Completed (2026-12-07 — Phase 1 & Phase 2)
- [x] Establish permanent repository knowledge system (`AGENTS.md`, `docs/PROJECT_STATE.md`, `docs/ARCHITECTURE.md`, `docs/decisions/`, `docs/ROADMAP.md`, `docs/DEVELOPMENT_LOG.md`, `docs/KNOWN_ISSUES.md`) and automated `npm run check` integrity gate
- [x] Strict validation of chaos scenario names and `hookspec.config.json` (fail fast on unknown scenarios/providers/JSON instead of silent pass)
- [x] Unify & harden `createNodeWebhookHandler` + `createWebhookHandler` (shared `dispatchVerifiedWebhook`, `onError` + safe 500 fallback, `Content-Length` 413 pre-check, Node URL reconstruction for Twilio, broader default idempotency keys)
- [x] Consistent `redirect: 'manual'` across `replayFixtures` and `cli.ts` `send`
- [x] Harden `action.yml` (env-bound inputs to prevent script injection + multi-endpoint `config`/`filter` mode)
- [x] Refresh `SECURITY.md` and `examples/` to match current SDK APIs

## Next Priorities (v1.6+)
- [ ] Add dedicated `loadHookspecConfig` invalid-JSON/provider/scenario unit tests and `replayFixtures` `redirect: 'manual'` test in a local-fs test suite (verified by inspection; add automated tests in a non-restricted environment)
- [ ] Optional copy-paste / zero-dep recipes for Redis (`SET NX PX`) and Postgres (`INSERT ... ON CONFLICT DO NOTHING`) `IdempotencyStore` adapters
- [ ] Typed payload helper maps for top providers (`stripe`, `github`, `shopify`) to improve autocomplete in `on` event routers
- [ ] Upgrade `actions/checkout` and `actions/setup-node` in `.github/workflows/ci.yml` once Dependabot opens or verifies v5/v6 compatibility
- [ ] Optional `hookspec chaos --strict` mode to fail when scenarios are skipped unexpectedly
