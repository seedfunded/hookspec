import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import {
  createIdempotencyGuard,
  createWebhookFixture,
  detectProvider,
  listProviders,
  MemoryIdempotencyStore,
  runChaosSuite,
  signWebhook,
  verifyWebhook,
} from '../index.js';

describe('hookspec v1.1.0 — new providers, auto-detection, idempotency & race chaos', () => {
  it('registers all 13 canonical providers', () => {
    assert.equal(listProviders().length, 13);
  });

  it('Paddle Billing: matches OpenSSL HMAC-SHA256 (ts:body), supports rotation & replay window', async () => {
    const secret = 'pdl_ntfset_test_key';
    const ts = 1700020000;
    const fixture = createWebhookFixture('paddle', 'transaction.completed', { timestamp: ts });
    const signed = await signWebhook('paddle', fixture.body, {
      secret,
      additionalSecrets: ['pdl_old_key'],
      timestamp: ts,
    });

    const expected = createHmac('sha256', secret).update(`${ts}:${fixture.body}`).digest('hex');
    assert.ok(signed.headers['Paddle-Signature']!.includes(`ts=${ts};h1=${expected}`));

    const ok = await verifyWebhook('paddle', signed.body, signed.headers, {
      secret: ['wrong', 'pdl_old_key'],
      now: ts + 3,
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.matchedSecretIndex, 1);

    const expired = await verifyWebhook('paddle', signed.body, signed.headers, {
      secret,
      now: ts + 600,
      toleranceSeconds: 300,
    });
    assert.equal(expired.valid, false);
    assert.equal(expired.code, 'TIMESTAMP_EXPIRED');
  });

  it('Lemon Squeezy: matches OpenSSL HMAC-SHA256 X-Signature header', async () => {
    const secret = 'ls_signing_key_123';
    const fixture = createWebhookFixture('lemonsqueezy', 'order_created');
    const signed = await signWebhook('lemonsqueezy', fixture.body, { secret, event: 'order_created' });

    const expected = createHmac('sha256', secret).update(fixture.body).digest('hex');
    assert.equal(signed.headers['X-Signature'], expected);
    assert.equal(signed.headers['X-Event-Name'], 'order_created');

    const ok = await verifyWebhook('lemonsqueezy', signed.body, signed.headers, { secret });
    assert.equal(ok.valid, true);

    const bad = await verifyWebhook('lemonsqueezy', signed.body + '!', signed.headers, { secret });
    assert.equal(bad.valid, false);
    assert.equal(bad.code, 'SIGNATURE_MISMATCH');
  });

  it('Vercel: matches OpenSSL HMAC-SHA1 x-vercel-signature header', async () => {
    const secret = 'vercel_webhook_key';
    const fixture = createWebhookFixture('vercel', 'deployment.succeeded');
    const signed = await signWebhook('vercel', fixture.body, { secret });

    const expected = createHmac('sha1', secret).update(fixture.body).digest('hex');
    assert.equal(signed.headers['x-vercel-signature'], expected);

    const ok = await verifyWebhook('vercel', signed.body, signed.headers, { secret });
    assert.equal(ok.valid, true);
  });

  it('GitLab: verifies X-Gitlab-Token in constant time and supports key rotation', async () => {
    const secret = 'gl_token_secret_abc';
    const fixture = createWebhookFixture('gitlab', 'Push Hook');
    const signed = await signWebhook('gitlab', fixture.body, { secret, event: 'Push Hook' });

    const ok = await verifyWebhook('gitlab', signed.body, signed.headers, {
      secret: ['old_token', secret],
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.matchedSecretIndex, 1);

    const bad = await verifyWebhook('gitlab', signed.body, signed.headers, { secret: 'wrong' });
    assert.equal(bad.valid, false);
    assert.equal(bad.code, 'SIGNATURE_MISMATCH');
  });

  it('Standard Webhooks aliases (standard, openai, supabase, polar) resolve to standard', async () => {
    const secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
    const signed = await signWebhook('polar', '{"type":"order.paid"}', { secret, timestamp: 1700030000 });
    const ok = await verifyWebhook('standard', signed.body, signed.headers, { secret, now: 1700030010 });
    assert.equal(ok.valid, true);
    assert.equal(ok.provider, 'standard');
    assert.ok(signed.headers['webhook-signature']);
  });

  it('detectProvider auto-detects all 13 providers from raw headers', async () => {
    assert.equal(detectProvider({ 'Stripe-Signature': 't=1,v1=abc' }), 'stripe');
    assert.equal(detectProvider({ 'Paddle-Signature': 'ts=1;h1=abc' }), 'paddle');
    assert.equal(detectProvider({ 'X-Hub-Signature-256': 'sha256=abc' }), 'github');
    assert.equal(detectProvider({ 'X-Shopify-Hmac-Sha256': 'abc==' }), 'shopify');
    assert.equal(detectProvider({ 'X-Slack-Signature': 'v0=abc' }), 'slack');
    assert.equal(detectProvider({ 'webhook-signature': 'v1,abc' }), 'standard');
    assert.equal(detectProvider({ 'svix-signature': 'v1,abc' }), 'svix');
    assert.equal(detectProvider({ 'Linear-Signature': 'abc' }), 'linear');
    assert.equal(detectProvider({ 'X-Twilio-Signature': 'abc=' }), 'twilio');
    assert.equal(detectProvider({ 'X-Signature-Ed25519': 'abc' }), 'discord');
    assert.equal(detectProvider({ 'x-vercel-signature': 'abc' }), 'vercel');
    assert.equal(detectProvider({ 'X-Gitlab-Token': 'tok' }), 'gitlab');
    assert.equal(detectProvider({ 'X-Signature': 'abc' }), 'lemonsqueezy');
    assert.equal(detectProvider({ 'Content-Type': 'application/json' }), null);
  });

  it('createIdempotencyGuard prevents concurrent double execution and releases on error', async () => {
    const store = new MemoryIdempotencyStore();
    const guard = createIdempotencyGuard({ store, ttlSeconds: 60 });
    let executions = 0;

    const results = await Promise.all([
      guard.run('evt_race_1', async () => {
        executions++;
        await new Promise((r) => setTimeout(r, 15));
        return 'processed';
      }),
      guard.run('evt_race_1', async () => {
        executions++;
        return 'should-not-run';
      }),
      guard.run('evt_race_1', async () => {
        executions++;
        return 'should-not-run';
      }),
    ]);

    assert.equal(executions, 1);
    assert.equal(results.filter((r) => !r.duplicate).length, 1);
    assert.equal(results.filter((r) => r.duplicate).length, 2);

    // On handler error, key is released so retry can succeed
    await assert.rejects(() =>
      guard.run('evt_retry_1', async () => {
        throw new Error('transient db outage');
      })
    );
    const retried = await guard.run('evt_retry_1', async () => 'recovered');
    assert.equal(retried.duplicate, false);
    assert.equal(retried.value, 'recovered');
  });

  it('chaos suite enforces maxLatencyMs SLA and concurrent-duplicate race checks', async () => {
    const secret = 'chaos_v11_key';
    const slowFetch: typeof fetch = async () => {
      await new Promise((r) => setTimeout(r, 40));
      return new Response('ok', { status: 200 });
    };

    const latencyFail = await runChaosSuite({
      provider: 'github',
      url: 'https://example.com/webhooks',
      secret,
      scenarios: ['valid'],
      maxLatencyMs: 10,
      fetchFn: slowFetch,
    });
    assert.equal(latencyFail.passed, false);
    assert.equal(latencyFail.failedCount, 1);

    let callCount = 0;
    const raceCrashFetch: typeof fetch = async () => {
      callCount++;
      // Simulate naive handler crashing with 500 on concurrent duplicate
      return new Response(callCount === 1 ? 'ok' : 'unique constraint error', {
        status: callCount === 1 ? 200 : 500,
      });
    };

    const raceFail = await runChaosSuite({
      provider: 'github',
      url: 'https://example.com/webhooks',
      secret,
      scenarios: ['concurrent-duplicate'],
      concurrency: 3,
      fetchFn: raceCrashFetch,
    });
    assert.equal(raceFail.passed, false);
    assert.equal(raceFail.results[0]!.attempts, 3);
  });
});
