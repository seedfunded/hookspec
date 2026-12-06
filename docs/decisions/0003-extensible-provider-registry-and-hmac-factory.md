# ADR 0003: Extensible Provider Registry & Declarative HMAC Factory

- **Status:** Accepted
- **Date:** 2026-12-05 (retroactively documented 2026-12-07)

## Context

Earlier releases (`v1.0–v1.4`) used a closed union `CanonicalProviderId` and a static provider map, plus ~220 lines of duplicated HMAC verification logic across GitHub, Shopify, Lemon Squeezy, and Vercel. Users with internal or niche webhook providers could not use `hookspec` without forking.

## Decision

1. Introduce `defineHmacProvider(spec)` in `src/providers/factory.ts` so standard HMAC adapters inherit fail-closed secret checks, constant-time comparison, secret rotation, and prefix/encoding handling from one audited implementation.
2. Introduce `ProviderRegistry` (`createRegistry()`, `defaultRegistry`, `registerProvider()`, `unregisterProvider()`) in `src/providers/index.ts` and open `CanonicalProviderId` / `ProviderId` while preserving `BuiltInProviderId` for autocomplete.

## Consequences

- **Positive:** Eliminated ~220 lines of duplicated crypto boilerplate; custom providers automatically work across `signWebhook`, `verifyWebhook`, `detectProvider`, `createWebhookFixture`, and `runChaosSuite`.
- **Trade-offs:** Callers needing strict built-in-only typing should import `BuiltInProviderId` rather than `CanonicalProviderId`.
