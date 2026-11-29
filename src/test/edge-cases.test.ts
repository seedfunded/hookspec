import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createWebhookFixture, signWebhook, verifyWebhook } from '../index.js';

describe('hookspec — edge cases & CJS compatibility', () => {
  it('handles multi-byte UTF-8 and emoji payloads across HMAC providers', async () => {
    const payload = JSON.stringify({ message: 'Payment received 🚀 — ঢাকা / 東京 / café', amount: 4200 });
    const secret = 'utf8_test_signing_key';
    for (const provider of ['stripe', 'github', 'shopify', 'slack', 'svix', 'linear'] as const) {
      const signed = await signWebhook(provider, payload, { secret, timestamp: 1700010000 });
      const res = await verifyWebhook(provider, signed.body, signed.headers, { secret, now: 1700010010 });
      assert.equal(res.valid, true, `UTF-8 verification failed for ${provider}`);
    }
  });

  it('Twilio: signs and verifies JSON payloads with bodySHA256 integrity check', async () => {
    const { createHash } = await import('node:crypto');
    const authToken = 'twilio_json_token';
    const baseUrl = 'https://example.com/webhooks/twilio-json';
    const jsonPayload = JSON.stringify({ event: 'delivered', sid: 'SM123' });

    const signed = await signWebhook('twilio', jsonPayload, { secret: authToken, url: baseUrl });
    const sha = createHash('sha256').update(jsonPayload).digest('hex');
    const urlWithSha = `${baseUrl}?bodySHA256=${sha}`;

    const ok = await verifyWebhook('twilio', jsonPayload, signed.headers, { secret: authToken, url: urlWithSha });
    assert.equal(ok.valid, true);

    const tampered = await verifyWebhook('twilio', jsonPayload + ' ', signed.headers, { secret: authToken, url: urlWithSha });
    assert.equal(tampered.valid, false);
    assert.equal(tampered.code, 'SIGNATURE_MISMATCH');
  });

  it('rejects empty headers and unknown providers cleanly', async () => {
    const res = await verifyWebhook('stripe', '{}', {}, { secret: 'k' });
    assert.equal(res.valid, false);
    assert.equal(res.code, 'MISSING_SIGNATURE');
    await assert.rejects(() => signWebhook('unknown-provider', '{}', { secret: 'k' }), /Unsupported webhook provider/);
  });

  it('CommonJS require() build exports and verifies identically to ESM', async () => {
    const require = createRequire(import.meta.url);
    const cjs = require('../../cjs/index.cjs') as typeof import('../index.js');
    const fixture = createWebhookFixture('github', 'push');
    const signed = await cjs.signWebhook('github', fixture.body, { secret: 'cjs_key' });
    const verified = await cjs.verifyWebhook('github', signed.body, signed.headers, { secret: 'cjs_key' });
    assert.equal(verified.valid, true);
  });
});
