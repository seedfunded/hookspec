# hookspec

**Zero-dependency offline webhook signer, multi-provider verifier, chaos simulator, and CI test harness.**

Test Stripe, GitHub, Shopify, Slack, Svix/Clerk/Resend, Linear, Twilio, and Discord webhooks locally and in CI with provider-accurate cryptographic signatures and automated chaos scenarios—no tunnels, no accounts, and zero runtime dependencies.

Built purely on the Web Crypto API (`crypto.subtle`), so the SDK runs identically in **Node.js 20+**, **Bun**, **Deno**, **Cloudflare Workers**, and **Next.js Edge**.

## Supported Providers

| Provider | Aliases | Signature Scheme | Replay Window |
| :--- | :--- | :--- | :--- |
| **Stripe** | `stripe` | `Stripe-Signature: t=...,v1=...` (HMAC-SHA256, multi-sig) | Yes (300s default) |
| **GitHub** | `github` | `X-Hub-Signature-256: sha256=...` (HMAC-SHA256) | No |
| **Shopify** | `shopify` | `X-Shopify-Hmac-Sha256` (Base64 HMAC-SHA256) | No |
| **Slack** | `slack` | `X-Slack-Signature: v0=...` + `X-Slack-Request-Timestamp` | Yes (300s default) |
| **Svix** | `svix`, `clerk`, `resend` | `svix-signature: v1,<base64>` + `webhook-*` Standard Webhooks | Yes (300s default) |
| **Linear** | `linear` | `Linear-Signature` (HMAC-SHA256 + optional `webhookTimestamp`) | Optional |
| **Twilio** | `twilio` | `X-Twilio-Signature` (HMAC-SHA1 over URL + sorted params / `bodySHA256`) | No |
| **Discord** | `discord` | `X-Signature-Ed25519` + `X-Signature-Timestamp` (Ed25519) | Optional |

## Quickstart (CLI)

~~~bash
# Send a signed Stripe webhook to localhost (zero ngrok)
npx hookspec send stripe payment_intent.succeeded \
  --url http://localhost:3000/api/webhooks/stripe \
  --secret whsec_test_123

# Run the full chaos & security suite against your endpoint
npx hookspec chaos stripe \
  --url http://localhost:3000/api/webhooks/stripe \
  --secret whsec_test_123 \
  --junit ./webhook-chaos.xml

# Record live webhooks into redacted fixtures, then replay them in CI
npx hookspec record --port 4040 --forward http://localhost:3000/api/webhooks --out ./fixtures
npx hookspec replay ./fixtures --url http://localhost:3000/api/webhooks --resign github --secret dev_secret

# List all providers & events, or generate an Ed25519 keypair for Discord
npx hookspec list
npx hookspec keygen
~~~

## Quickstart (SDK)

~~~bash
npm install hookspec
~~~

~~~ts
import { verifyWebRequest } from 'hookspec';

export async function POST(request: Request) {
  const result = await verifyWebRequest('stripe', request, {
    secret: [process.env.STRIPE_WEBHOOK_SECRET!, process.env.STRIPE_WEBHOOK_SECRET_PREV!],
    toleranceSeconds: 300,
  });

  if (!result.valid) {
    return Response.json({ error: result.code, reason: result.reason }, { status: 400 });
  }

  const event = JSON.parse(result.rawBody);
  return Response.json({ received: true, id: event.id });
}
~~~

## GitHub Action (CI Gate)

~~~yaml
- name: Verify webhook security & idempotency
  uses: seedfunded/hookspec@v1
  with:
    provider: stripe
    url: http://127.0.0.1:3000/api/webhooks/stripe
    secret: ci_test_secret
    junit: hookspec-junit.xml
~~~

## Benchmarks

Measured with `node scripts/bench.mjs` (2,000 verifications per provider, Node v26.13.1, Apple M5):

| Provider | Throughput | Time (2,000 verifications) |
| :--- | :--- | :--- |
| **Linear** | 99,547 ops/sec | 20.1ms |
| **Slack** | 81,136 ops/sec | 24.6ms |
| **Shopify** | 79,424 ops/sec | 25.2ms |
| **GitHub** | 77,647 ops/sec | 25.8ms |
| **Svix / Clerk / Resend** | 70,456 ops/sec | 28.4ms |
| **Twilio** | 68,960 ops/sec | 29.0ms |
| **Stripe** | 42,332 ops/sec | 47.2ms |

## License

MIT © 2026 ([@seedfunded](https://github.com/seedfunded))
