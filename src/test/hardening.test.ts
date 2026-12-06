import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  ALL_CHAOS_SCENARIOS,
  createNodeWebhookHandler,
  createWebhookFixture,
  createWebhookHandler,
  isValidChaosScenario,
  runChaosSuite,
  signWebhook,
} from '../index.js';

function createMockNodeReqRes(options: {
  method?: string;
  url?: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
}) {
  const req = new EventEmitter() as IncomingMessage & EventEmitter;
  req.method = options.method ?? 'POST';
  req.url = options.url ?? '/webhooks';
  req.headers = {};
  for (const [k, v] of Object.entries(options.headers ?? {})) {
    req.headers[k.toLowerCase()] = v;
  }

  let statusCode = 200;
  let outHeaders: Record<string, string> = {};
  let outBody = '';
  let headersSent = false;
  const res = {
    get headersSent() {
      return headersSent;
    },
    writeHead(code: number, headers?: Record<string, string>) {
      statusCode = code;
      outHeaders = headers ?? {};
      headersSent = true;
      return res;
    },
    end(chunk?: string | Buffer) {
      if (chunk !== undefined) outBody += chunk.toString();
      return res;
    },
  } as unknown as ServerResponse;

  const sendBody = () => {
    if (options.body !== undefined) {
      req.emit('data', Buffer.isBuffer(options.body) ? options.body : Buffer.from(options.body, 'utf8'));
    }
    req.emit('end');
  };

  return {
    req,
    res,
    sendBody,
    getResult: () => ({ statusCode, headers: outHeaders, body: outBody }),
  };
}

describe('hookspec hardening — scenario validation, Node error safety, URL reconstruction & idempotency', () => {
  it('runChaosSuite throws on unknown scenario names instead of silently passing', async () => {
    assert.equal(isValidChaosScenario('valid'), true);
    assert.equal(isValidChaosScenario('retry-backoff'), true);
    assert.equal(isValidChaosScenario('invald-signature'), false);
    assert.ok(ALL_CHAOS_SCENARIOS.includes('raw-body-whitespace'));

    await assert.rejects(
      () =>
        runChaosSuite({
          provider: 'stripe',
          url: 'http://hookspec.local/webhook',
          secret: 'stripe_sample_key',
          scenarios: ['valid', 'not-a-real-scenario' as never],
        }),
      /Unknown chaos scenario\(s\): not-a-real-scenario/
    );
  });

  it('createNodeWebhookHandler catches callback errors safely, releases idempotency lease, and supports onError', async () => {
    const key = 'node_err_key';
    let attempts = 0;

    const handler = createNodeWebhookHandler({
      provider: 'stripe',
      secret: key,
      idempotency: true,
      onEvent: () => {
        attempts++;
        if (attempts === 1) throw new Error('transient DB timeout');
        return Response.json({ recovered: true }, { status: 200 });
      },
      onError: () => Response.json({ error: 'RETRY_LATER' }, { status: 503 }),
    });

    const fixture = createWebhookFixture('stripe', 'payment_intent.succeeded');
    const signed = await signWebhook('stripe', fixture.body, { secret: key });

    const m1 = createMockNodeReqRes({ headers: signed.headers, body: signed.body });
    const p1 = handler(m1.req, m1.res);
    m1.sendBody();
    await p1;
    assert.equal(m1.getResult().statusCode, 503);
    assert.equal(attempts, 1);

    const m2 = createMockNodeReqRes({ headers: signed.headers, body: signed.body });
    const p2 = handler(m2.req, m2.res);
    m2.sendBody();
    await p2;
    assert.equal(m2.getResult().statusCode, 200);
    assert.equal(attempts, 2);
  });

  it('createNodeWebhookHandler pre-checks Content-Length (413) and reconstructs URL for Twilio', async () => {
    const limited = createNodeWebhookHandler({
      provider: 'github',
      secret: 'gh_sample_key',
      maxBodyBytes: 64,
    });
    const big = createMockNodeReqRes({
      headers: { 'content-length': '999999' },
    });
    await limited(big.req, big.res);
    assert.equal(big.getResult().statusCode, 413);

    const twilioKey = 'twilio_sample_key';
    const targetUrl = 'https://api.example.com/webhooks/twilio';
    const formBody = 'MessageSid=SM_TEST_123&Body=Hello';
    const signed = await signWebhook('twilio', formBody, {
      secret: twilioKey,
      url: targetUrl,
    });

    let seenCount = 0;
    const twilioHandler = createNodeWebhookHandler({
      provider: 'twilio',
      secret: twilioKey,
      idempotency: true,
      onEvent: () => {
        seenCount++;
        return Response.json({ ok: true });
      },
    });

    const m1 = createMockNodeReqRes({
      url: '/webhooks/twilio',
      headers: {
        ...signed.headers,
        host: 'api.example.com',
        'x-forwarded-proto': 'https',
      },
      body: formBody,
    });
    const p1 = twilioHandler(m1.req, m1.res);
    m1.sendBody();
    await p1;
    assert.equal(m1.getResult().statusCode, 200);
    assert.equal(seenCount, 1);

    const m2 = createMockNodeReqRes({
      url: '/webhooks/twilio',
      headers: {
        ...signed.headers,
        host: 'api.example.com',
        'x-forwarded-proto': 'https',
      },
      body: formBody,
    });
    const p2 = twilioHandler(m2.req, m2.res);
    m2.sendBody();
    await p2;
    assert.equal(m2.getResult().statusCode, 200);
    assert.equal(seenCount, 1);
  });

  it('createWebhookHandler deduplicates Lemon Squeezy meta.webhook_id', async () => {
    const key = 'ls_sample_key';
    let count = 0;
    const handler = createWebhookHandler({
      provider: 'lemonsqueezy',
      secret: key,
      idempotency: true,
      onEvent: () => {
        count++;
        return Response.json({ ok: true });
      },
    });

    const body = JSON.stringify({
      meta: { event_name: 'order_created', webhook_id: 'wh_ls_999' },
      data: { id: 'ord_1' },
    });
    const signed = await signWebhook('lemonsqueezy', body, { secret: key, event: 'order_created' });

    const r1 = await handler(new Request('https://app.test/wh', { method: 'POST', headers: signed.headers, body }));
    const r2 = await handler(new Request('https://app.test/wh', { method: 'POST', headers: signed.headers, body }));
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(count, 1);
  });
});
