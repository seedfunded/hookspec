# ADR 0001: Zero Runtime Dependencies & Web Crypto Only

- **Status:** Accepted
- **Date:** 2026-11-29 (retroactively documented 2026-12-07)

## Context

Webhook verification SDKs are frequently imported into edge runtimes (Cloudflare Workers, Next.js Edge, Deno, Bun) as well as Node.js servers. Pulling in Node-only crypto packages or large third-party dependency trees increases supply-chain exposure, breaks edge compatibility, and bloats cold starts.

## Decision

Keep `package.json` `"dependencies": {}` permanently empty and implement all cryptographic primitives (HMAC-SHA256, HMAC-SHA1, SHA-256, Ed25519) using the standard Web Crypto API (`globalThis.crypto.subtle`) in `src/crypto.ts`, with Node.js >= 20 as the minimum Node version.

## Consequences

- **Positive:** Identical cryptographic behavior across Node 20+, Bun, Deno, Cloudflare Workers, and Next.js Edge; zero transitive supply-chain surface.
- **Trade-offs:** All provider signing/verification must be async (`Promise`), and constant-time comparison (`timingSafeEqual`) is maintained in `src/crypto.ts` rather than relying on `node:crypto.timingSafeEqual`.
