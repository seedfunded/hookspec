import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createWebhookFixture,
  createWebhookHandler,
  interpolateEnv,
  loadHookspecConfig,
  runChaosSuite,
  runConfigTests,
  signWebhook,
  verifyWebhook,
} from '../index.js';

describe('hookspec v1.2.0 — Standard Webhooks, raw-body chaos, fail-closed keys, handler & config runner', () => {
  it('Standard Webhooks (OpenAI / Supabase): emits webhook-* headers and verifies cleanly', async () => {
    const secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
    const fixture = createWebhookFixture('openai', 'response.completed', { timestamp: 1700050000 });
    const signed = await signWebhook('openai', fixture.body, {
      secret,
      id: 'wh_openai_123',
      timestamp: 1700050000,
    });

    assert.equal(signed.headers['webhook-id'], 'wh_openai_123');
    assert.equal(signed.headers['webhook-timestamp'], '1700050000');
    assert.ok(signed.headers['webhook-signature']!.startsWith('v1,'));
    assert.equal(signed.headers['svix-signature'], undefined);

    const ok = await verifyWebhook('supabase', signed.body, signed.headers, {
      secret,
      now: 1700050010,
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.provider, 'standard');
  });

  it('fails closed with INVALID_KEY when secret is empty or whitespace', async () => {
    const signed = await signWebhook('github', '{"ok":true}', { secret: 'real_secret' });

    const emptyRes = await verifyWebhook('github', signed.body, signed.headers, { secret: '' });
    assert.equal(emptyRes.valid, false);
    assert.equal(emptyRes.code, 'INVALID_KEY');

    const spaceArrayRes = await verifyWebhook('github', signed.body, signed.headers, {
      secret: ['   ', ''],
    });
    assert.equal(spaceArrayRes.valid, false);
    assert.equal(spaceArrayRes.code, 'INVALID_KEY');

    await assert.rejects(
      () => signWebhook('github', '{}', { secret: '   ' }),
      /non-empty string/
    );
  });

  it('raw-body-whitespace chaos scenario catches handlers that re-serialize JSON.stringify(req.body)', async () => {
    const secret = 'raw_body_trap_secret';

    // Buggy handler: parses JSON and re-stringifies before verifying
    const buggyFetch: typeof fetch = async (_url, init) => {
      const raw = String(init?.body ?? '');
      const reserialized = JSON.stringify(JSON.parse(raw));
      const res = await verifyWebhook('stripe', reserialized, init?.headers as Record<string, string>, {
        secret,
      });
      return new Response(res.valid ? 'ok' : 'bad sig', { status: res.valid ? 200 : 400 });
    };

    const buggyReport = await runChaosSuite({
      provider: 'stripe',
      url: 'https://example.com/webhooks',
      secret,
      scenarios: ['valid', 'raw-body-whitespace'],
      fetchFn: buggyFetch,
    });
    assert.equal(buggyReport.passed, false);
    assert.equal(buggyReport.results[0]!.passed, true); // compact JSON passes by luck
    assert.equal(buggyReport.results[1]!.passed, false); // whitespace JSON catches the bug!

    // Proper handler: verifies exact raw bytes
    const properFetch: typeof fetch = async (_url, init) => {
      const raw = String(init?.body ?? '');
      const res = await verifyWebhook('stripe', raw, init?.headers as Record<string, string>, {
        secret,
      });
      return new Response(res.valid ? 'ok' : 'bad sig', { status: res.valid ? 200 : 400 });
    };

    const properReport = await runChaosSuite({
      provider: 'stripe',
      url: 'https://example.com/webhooks',
      secret,
      scenarios: ['valid', 'raw-body-whitespace'],
      fetchFn: properFetch,
    });
    assert.equal(properReport.passed, true);
  });

  it('createWebhookHandler verifies, parses JSON, deduplicates concurrently, and returns safe 400s', async () => {
    const secret = 'whsec_handler_test';
    let processed = 0;

    const handler = createWebhookHandler<{ id: string; type: string }>({
      provider: 'stripe',
      secret,
      idempotency: true,
      onEvent(ctx) {
        processed++;
        return Response.json({ handled: ctx.payload.id }, { status: 201 });
      },
    });

    const fixture = createWebhookFixture('stripe', 'payment_intent.succeeded');
    const signed = await signWebhook('stripe', fixture.body, { secret });

    // 1. Forged request returns safe 400 without invoking onEvent
    const badReq = new Request('https://app.test/webhooks/stripe', {
      method: 'POST',
      headers: { ...signed.headers, 'Stripe-Signature': 't=1,v1=deadbeef' },
      body: signed.body,
    });
    const badRes = await handler(badReq);
    assert.equal(badRes.status, 400);
    assert.equal(processed, 0);

    // 2. Concurrent duplicate valid deliveries invoke onEvent exactly once
    const makeValidReq = () =>
      new Request('https://app.test/webhooks/stripe', {
        method: 'POST',
        headers: signed.headers,
        body: signed.body,
      });

    const [r1, r2] = await Promise.all([handler(makeValidReq()), handler(makeValidReq())]);
    assert.equal(processed, 1);
    const statuses = [r1.status, r2.status].sort();
    assert.deepEqual(statuses, [200, 201]);
  });

  it('hookspec.config.json interpolates env vars and runs multi-endpoint chaos suites', async () => {
    assert.equal(interpolateEnv('${TEST_KEY}', { TEST_KEY: 'abc' }), 'abc');
    assert.throws(() => interpolateEnv('${MISSING_KEY}', {}), /MISSING_KEY/);

    const dir = mkdtempSync(join(tmpdir(), 'hookspec-cfg-'));
    const cfgPath = join(dir, 'hookspec.config.json');
    try {
      writeFileSync(
        cfgPath,
        JSON.stringify({
          endpoints: [
            {
              name: 'OpenAI webhook',
              provider: 'openai',
              url: 'https://example.com/webhooks/openai',
              secret: '${OPENAI_SEC}',
              scenarios: ['valid', 'raw-body-whitespace'],
            },
            {
              name: 'GitHub webhook',
              provider: 'github',
              url: 'https://example.com/webhooks/github',
              secret: '${GH_SEC}',
              scenarios: ['valid', 'invalid-signature'],
            },
          ],
        }),
        'utf8'
      );

      const config = loadHookspecConfig(cfgPath, {
        OPENAI_SEC: 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
        GH_SEC: 'gh_secret_123',
      });
      assert.equal(config.endpoints.length, 2);

      const mockFetch: typeof fetch = async (input, init) => {
        const url = String(input);
        const body = String(init?.body ?? '');
        const headers = init?.headers as Record<string, string>;
        const res = url.includes('openai')
          ? await verifyWebhook('openai', body, headers, {
              secret: 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
            })
          : await verifyWebhook('github', body, headers, { secret: 'gh_secret_123' });
        return new Response(res.valid ? 'ok' : 'fail', { status: res.valid ? 200 : 400 });
      };

      const runReport = await runConfigTests(config, mockFetch);
      assert.equal(runReport.passed, true);
      assert.equal(runReport.passedEndpoints, 2);
      assert.equal(runReport.failedEndpoints, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
