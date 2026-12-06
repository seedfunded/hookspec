# Architecture

`hookspec` is organized as a layered, zero-dependency TypeScript codebase with strict separation between runtime-agnostic Web Crypto core modules and Node.js-specific I/O modules.

## Module Map & Dependency Boundaries

```text
src/types.ts          Pure TypeScript interfaces & unions (no runtime imports)
       │
src/crypto.ts         Web Crypto HMAC/SHA/Ed25519, constant-time compare, validateTimestamp
       │
src/providers/        Provider adapters, defineHmacProvider factory, ProviderRegistry
  ├── factory.ts      Declarative HMAC provider builder
  ├── standard-base.ts Shared Standard Webhooks / Svix engine
  ├── index.ts        createRegistry(), defaultRegistry, register/unregister/detect
  └── <provider>.ts   13 built-in provider adapters
       │
       ├──► src/fixtures/index.ts     Built-in & custom provider event fixtures
       ├──► src/idempotency/index.ts  Two-phase lease-then-commit guard & MemoryIdempotencyStore
       ├──► src/adapters/index.ts     verifyWebRequest (Fetch), readRawBody & verifyNodeRequest (Node)
       │          │
       │          └──► src/handler/index.ts   createWebhookHandler (Fetch) & createNodeWebhookHandler (Node)
       ├──► src/chaos/index.ts        runChaosSuite, testWebhookHandler, formatters, diagnoseChaosReport
       │          │
       │          └──► src/config/index.ts    hookspec.config.json loader, env interpolation, multi-endpoint runner
       └──► src/recorder/index.ts     Node HTTP fixture recorder & replayer

src/index.ts          Public SDK entry point (exports ".", "./chaos", "./fixtures")
src/cli.ts            Node CLI entry point (bin: "hookspec")
```

## Runtime Portability Rule

- **Web Standard / Edge-safe modules** (must NEVER import `node:*` modules):
  - `src/types.ts`, `src/crypto.ts`, `src/providers/*`, `src/fixtures/*`, `src/idempotency/*`, `src/chaos/index.ts`.
- **Node.js I/O modules** (allowed to import `node:*` built-ins):
  - `src/adapters/index.ts` (type-only `node:stream` + `Buffer` in Node helpers), `src/handler/index.ts` (type-only `node:http` in Node handler), `src/recorder/index.ts`, `src/config/index.ts`, `src/cli.ts`.

## Core Data Flows

1. **Verification flow:** Raw request bytes (`Uint8Array` / `Buffer` / `string`) → byte-size guard (`maxBodyBytes`) → fail-closed `normalizeSecrets()` → provider adapter `verify()` (header extraction → timestamp window check via `validateTimestamp()` → constant-time digest check across rotated secrets) → structured `VerifyResult`.
2. **Handler flow:** Incoming HTTP request → POST-only check (405) → bounded raw-body read (413) → signature verification (400 + optional `onRejected`) → payload parse (JSON or form-urlencoded) → `extractEventName()` → optional two-phase `IdempotencyGuard.run()` → `on[eventName]` / `on['*']` / `onEvent` callback → HTTP response.
3. **Chaos flow:** `runChaosSuite()` (HTTP) or `testWebhookHandler()` (in-process Fetch) → generates fixtures per scenario → signs/mutates payloads and headers → dispatches with `redirect: 'manual'` → asserts HTTP 2xx/4xx + latency SLA → returns `ChaosSuiteReport` (convertible to terminal report, JUnit XML, or `diagnoseChaosReport()` remediation advice).

## Extension Points

- **Custom providers:** Use `defineHmacProvider(spec)` or implement `ProviderAdapter`, then register via `registerProvider(adapter)` or an isolated `createRegistry([...adapters])`.
- **Custom idempotency backends:** Implement `IdempotencyStore` (`acquire`, `commit`, `release`) for Redis (`SET NX PX`) or Postgres (`INSERT ... ON CONFLICT DO NOTHING`).
- **Custom event routing & keys:** Supply `getEventName` and `getIdempotencyKey` to `createWebhookHandler` / `createNodeWebhookHandler`.

## Packaging & Build Pipeline

- `npm run build:esm`: compiles `tsconfig.json` → `dist/esm/*.js` + `.d.ts`.
- `npm run build:cjs`: compiles `tsconfig.cjs.json` → `dist/cjs/*.cjs` via `scripts/fix-cjs.mjs`.
- `package.json` `exports` exposes `.`, `./chaos`, and `./fixtures` for both ESM (`import`) and CJS (`require`).
