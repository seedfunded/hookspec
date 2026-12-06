# Security Policy

## Reporting a Vulnerability

If you discover a cryptographic bug, timing side-channel, signature bypass, SSRF issue, or header-redaction flaw in `hookspec`, please report it privately via GitHub Security Advisories on `seedfunded/hookspec` rather than opening a public issue.

## Security Design Principles

- **Constant-time comparisons:** All signature and token checks use constant-time byte comparisons (`timingSafeEqual` / `timingSafeEqualStrings`).
- **Fail-closed secret handling:** Empty or whitespace-only secrets always fail closed with `INVALID_KEY` across both top-level helpers and direct provider adapter calls.
- **Zero runtime dependencies:** All cryptographic primitives rely exclusively on the standard Web Crypto API (`globalThis.crypto.subtle`).
- **Replay & timestamp protection:** Timestamped providers (`stripe`, `paddle`, `slack`, `svix`, `standard`, `linear`, `discord`) enforce replay tolerance windows (300s default where required), reject duplicate `t=`/`ts=` fields, and flag millisecond-vs-second timestamp mismatches.
- **Bounded request reads & method guards:** `verifyWebRequest`, `readRawBody`, `createWebhookHandler`, and `createNodeWebhookHandler` enforce `maxBodyBytes` (default 1 MiB, HTTP 413) and POST-only delivery (HTTP 405).
- **SSRF redirect protection:** Outbound HTTP requests in `runChaosSuite`, `startRecorder --forward`, `replayFixtures`, and `hookspec send` use `redirect: 'manual'` so misconfigured or untrusted endpoints cannot redirect requests to internal hosts.
- **Fixture sanitization:** The local `record` proxy redacts `authorization`, `cookie`, `set-cookie`, `proxy-authorization`, `x-api-key`, and `x-gitlab-token` headers before writing fixtures to disk.
