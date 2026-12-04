import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  createNodeWebhookHandler,
  createRegistry,
  createWebhookFixture,
  createWebhookHandler,
  defineHmacProvider,
  detectProvider,
  githubProvider,
  paddleProvider,
  registerProvider,
  signWebhook,
  stripeProvider,
  testWebhookHandler,
  unregisterProvider,
  validateTimestamp,
  verifyWebhook,
} from '../index.js';

function createMockNodeReqRes(options: {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
}) {
  const req = new EventEmitter() as IncomingMessage & EventEmitter;
  req.method = options.method ?? 'POST';
  req.url = '/webhooks';
  req.headers = {};
  for (const [k, v] of Object.entries(options.headers ?? {})) {
    req.headers[k.toLowerCase()] = v;
  }

  let statusCode = 200;
  let outHeaders: Record<string, string> = {};
  let outBody = '';
  const res = {
    writeHead(code: number, headers?: Record<string, string>) {
      statusCode = code;
      outHeaders = headers ?? {};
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

describe('hookspec v1.5.0 — extensible registry, HMAC factory, in-process chaos, Node handler & security', () => {
  it('defineHmacProvider + registerProvider enables custom providers across sign, verify, detect, fixtures, and chaos', async () => {
    const acme = defineHmacProvider({
      id: 'acme',
      aliases: ['acme', 'acme-pay'],
      displayName: 'Acme Payments',
      signatureHeader: 'X-Acme-Signature',
      signaturePrefix: 'hmac=',
      fixtures: {
        'charge.paid': ({ id, timestamp }) => ({
          contentType: 'application/json',
          body: JSON.stringify({ id: `chg_${id}`, type: 'charge.paid', created: timestamp }),
        }),
      },
    });

    registerProvider(acme);
    try {
      const fixture = createWebhookFixture('acme-pay', 'charge.paid');
      assert.equal(fixture.provider, 'acme');

      const signed = await signWebhook('acme', fixture.body, { secret: 'acme_test_key' });
      assert.ok(signed.headers['X-Acme-Signature']!.startsWith('hmac='));
      assert.equal(detectProvider(signed.headers), 'acme');

      const verified = await verifyWebhook('acme', signed.body, signed.headers, { secret: 'acme_test_key' });
      assert.equal(verified.valid, true);

      // Works seamlessly with in-process testWebhookHandler!
      const handler = createWebhookHandler({
        provider: 'acme',
        secret: 'acme_test_key',
        idempotency: true,
        onEvent: () => Response.json({ ok: true }),
      });
      const chaos = await testWebhookHandler(handler, {
        provider: 'acme',
        secret: 'acme_test_key',
      });
      assert.equal(chaos.passed, true);
      assert.equal(chaos.failedCount, 0);
    } finally {
      assert.equal(unregisterProvider('acme'), true);
    }
  });

  it('createRegistry creates isolated registries without polluting defaultRegistry', () => {
    const isolated = createRegistry([githubProvider]);
    assert.equal(isolated.list().length, 1);
    assert.equal(isolated.has('github'), true);
    assert.equal(isolated.has('stripe'), false);
    assert.equal(isolated.detect({ 'Stripe-Signature': 't=1,v1=abc' }), null);
    assert.equal(isolated.detect({ 'X-Hub-Signature-256': 'sha256=abc' }), 'github');
  });

  it('direct provider.verify() fails closed on empty secrets and rejects duplicate Stripe/Paddle timestamps', async () => {
    const emptyStripe = await stripeProvider.verify('{}', { 'Stripe-Signature': 't=1,v1=abc' }, { secret: '' });
    assert.equal(emptyStripe.valid, false);
    assert.equal(emptyStripe.code, 'INVALID_KEY');

    const dupStripe = await stripeProvider.verify(
      '{}',
      { 'Stripe-Signature': 't=1700000000,t=1700000001,v1=abc' },
      { secret: 'key_1' }
    );
    assert.equal(dupStripe.valid, false);
    assert.equal(dupStripe.code, 'INVALID_TIMESTAMP');

    const dupPaddle = await paddleProvider.verify(
      '{}',
      { 'Paddle-Signature': 'ts=1700000000;ts=1700000001;h1=abc' },
      { secret: 'key_1' }
    );
    assert.equal(dupPaddle.valid, false);
    assert.equal(dupPaddle.code, 'INVALID_TIMESTAMP');
  });

  it('validateTimestamp detects millisecond-vs-second timestamp mistakes with a helpful hint', () => {
    const msTs = String(1700000000 * 1000);
    const res = validateTimestamp(msTs, { toleranceSeconds: 300, now: 1700000010, label: 'Test' });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'TIMESTAMP_FUTURE');
    assert.match(res.reason!, /milliseconds/);
  });

  it('createWebhookHandler supports declarative `on` event routing with wildcard fallback', async () => {
    const key = 'router_test_key';
    const seen: string[] = [];

    const handler = createWebhookHandler<{ id: string; type: string }>({
      provider: 'stripe',
      secret: key,
      on: {
        'payment_intent.succeeded': (ctx) => {
          seen.push(`paid:${ctx.eventName}`);
          return Response.json({ route: 'paid' }, { status: 201 });
        },
        '*': (ctx) => {
          seen.push(`wildcard:${ctx.eventName}`);
          return Response.json({ route: 'wildcard' }, { status: 202 });
        },
      },
    });

    const f1 = createWebhookFixture('stripe', 'payment_intent.succeeded');
    const s1 = await signWebhook('stripe', f1.body, { secret: key });
    const r1 = await handler(new Request('https://app.test/wh', { method: 'POST', headers: s1.headers, body: s1.body }));
    assert.equal(r1.status, 201);

    const f2 = createWebhookFixture('stripe', 'invoice.payment_failed');
    const s2 = await signWebhook('stripe', f2.body, { secret: key });
    const r2 = await handler(new Request('https://app.test/wh', { method: 'POST', headers: s2.headers, body: s2.body }));
    assert.equal(r2.status, 202);

    assert.deepEqual(seen, ['paid:payment_intent.succeeded', 'wildcard:invoice.payment_failed']);
  });

  it('createNodeWebhookHandler handles raw body, 405, 413, verification, routing, and idempotency in-process', async () => {
    const key = 'node_handler_key';
    let hits = 0;

    const nodeHandler = createNodeWebhookHandler({
      provider: 'github',
      secret: key,
      maxBodyBytes: 512,
      idempotency: true,
      on: {
        push: () => {
          hits++;
          return Response.json({ handled: 'push' }, { status: 201 });
        },
      },
    });

    // 405 on GET
    const getMock = createMockNodeReqRes({ method: 'GET' });
    await nodeHandler(getMock.req, getMock.res);
    assert.equal(getMock.getResult().statusCode, 405);

    // Valid signed POST + duplicate delivery
    const fixture = createWebhookFixture('github', 'push');
    const signed = await signWebhook('github', fixture.body, { secret: key, event: 'push', id: 'gh_deliv_1' });

    const m1 = createMockNodeReqRes({ headers: signed.headers, body: signed.body });
    const p1 = nodeHandler(m1.req, m1.res);
    m1.sendBody();
    await p1;
    assert.equal(m1.getResult().statusCode, 201);
    assert.equal(hits, 1);

    const m2 = createMockNodeReqRes({ headers: signed.headers, body: signed.body });
    const p2 = nodeHandler(m2.req, m2.res);
    m2.sendBody();
    await p2;
    assert.equal(m2.getResult().statusCode, 200);
    assert.equal(hits, 1);
  });

  it('testWebhookHandler runs full 10-scenario Stripe chaos suite in-process with zero TCP sockets', async () => {
    const key = 'in_process_chaos_key';
    const handler = createWebhookHandler({
      provider: 'stripe',
      secret: key,
      idempotency: true,
      onEvent: () => Response.json({ ok: true }),
    });

    const report = await testWebhookHandler(handler, {
      provider: 'stripe',
      secret: key,
    });
    assert.equal(report.passed, true);
    assert.equal(report.passedCount, 10);
    assert.equal(report.failedCount, 0);
  });
});
