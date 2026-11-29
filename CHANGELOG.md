# Changelog

All notable changes to `hookspec` will be documented in this file.

## [1.0.0] - 2026-11-29

### Added
- Zero-dependency Web Crypto signing and constant-time verification engine (`crypto.subtle`) compatible with Node 20+, Bun, Deno, Cloudflare Workers, and Edge runtimes.
- 8 provider-accurate adapters verified against official test vectors: **Stripe**, **GitHub**, **Shopify**, **Slack**, **Svix / Clerk / Resend** (including Standard Webhooks `webhook-*` headers), **Linear**, **Twilio**, and **Discord** (Ed25519).
- Zero-downtime multi-secret key rotation and configurable replay-window enforcement.
- Drop-in `verifyWebRequest` and `verifyNodeRequest` adapters.
- Built-in realistic event fixtures (`createWebhookFixture`, `listEvents`).
- Automated Chaos & Idempotency test runner (`runChaosSuite`) with terminal, JSON, and JUnit XML reporters.
- Local webhook capture proxy (`record`) with automatic sensitive header redaction and deterministic `replay` with optional re-signing.
- Zero-dependency CLI (`hookspec send`, `chaos`, `sign`, `verify`, `record`, `replay`, `list`, `keygen`).
- Reusable composite GitHub Action (`action.yml`).
