# Contributing to hookspec

Thank you for contributing to `hookspec`.

## Development Setup

1. Node.js 20+ is required.
2. Install dev dependencies: `npm install`
3. Build ESM + CJS outputs: `npm run build`
4. Run all unit and integration tests: `npm test`
5. Run type checks: `npm run typecheck`

## Adding a New Webhook Provider

1. Create `src/providers/<name>.ts` using `defineHmacProvider(...)` (from `src/providers/factory.ts`) for standard HMAC-based schemes, or implement `ProviderAdapter` directly using `src/crypto.ts` (Web Crypto only—zero external runtime dependencies).
2. Register the adapter in `src/providers/index.ts` (built-in `BUILTIN_ADAPTERS` list) and add its ID to `BuiltInProviderId` in `src/types.ts`.
3. Add at least one realistic event fixture in `src/fixtures/index.ts` (or via `fixtures` on the adapter).
4. Add unit tests in `src/test/providers.test.ts` verified against official provider test vectors or `node:crypto` OpenSSL output, including invalid signature, missing header, empty-secret fail-closed, and replay-window edge cases.
5. Update the provider table in `README.md`.

## Pull Request Checklist

- Zero runtime dependencies added (`package.json` `"dependencies": {}`).
- `npm run typecheck` and `npm test` pass cleanly.
- New behavior is covered by tests.
