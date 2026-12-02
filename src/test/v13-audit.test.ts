import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { Readable } from 'node:stream';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createWebhookHandler,
  diagnoseChaosReport,
  generateEd25519KeyPair,
  MemoryIdempotencyStore,
  PayloadTooLargeError,
  readRawBody,
  runChaosSuite,
  signWebhook,
  verifyNodeRequest,
  verifyWebhook,
  verifyWebRequest,
} from '../index.js';
import { startRecorder } from '../recorder/index.js';

describe('hookspec v1.3.0 — security hardening, audit regression & doctor diagnostics', () => {
  it('verifyWebRequest, verifyNodeRequest, and createWebhookHandler fail closed on empty keys', async () => {
    const req = new Request('https://app.test/webhooks/stripe', {
      method: 'POST',
      headers: { 'Stripe-Signature': 't=1,v1=abc' },
      body: '{}',
    });

    const webRes = await verifyWebRequest('stripe', req, { secret: '' });
    assert.equal(webRes.valid, false);
    assert.equal(webRes.code, 'INVALID_KEY');

    const nodeRes = await verifyNodeRequest('gitlab', { headers: {} }, '{}', { secret: '   ' });
    assert.equal(nodeRes.valid, false);
    assert.equal(nodeRes.code, 'INVALID_KEY');

    const handler = createWebhookHandler({ provider: 'stripe', secret: '', onEvent: () => {} });
    const httpRes = await handler(req);
    assert.equal(httpRes.status, 400);
    const body = (await httpRes.json()) as { error: string };
    assert.equal(body.error, 'INVALID_KEY');
  });

  it('enforces maxBodyBytes (HTTP 413) and POST-only (HTTP 405)', async () => {
    const k = 'unit_dos_key';
    const handler = createWebhookHandler({
      provider: 'github',
      secret: k,
      maxBodyBytes: 64,
      onEvent: () => {},
    });

    const getRes = await handler(new Request('https://app.test/webhooks', { method: 'GET' }));
    assert.equal(getRes.status, 405);
    assert.equal(getRes.headers.get('allow'), 'POST');

    const signed = await signWebhook('github', 'x'.repeat(200), { secret: k });
    const bigRes = await handler(
      new Request('https://app.test/webhooks', { method: 'POST', headers: signed.headers, body: signed.body })
    );
    assert.equal(bigRes.status, 413);

    const bigStream = Readable.from([Buffer.alloc(50, 'a'), Buffer.alloc(50, 'b')]);
    await assert.rejects(() => readRawBody(bigStream, { maxBytes: 64 }), PayloadTooLargeError);

    const okStream = Readable.from([Buffer.from('hello '), Buffer.from('world')]);
    assert.equal((await readRawBody(okStream, { maxBytes: 64 })).toString('utf8'), 'hello world');
  });

  it('Discord rejects non-numeric timestamps with INVALID_TIMESTAMP when toleranceSeconds > 0', async () => {
    const { publicKeyHex, privateKeyHex } = await generateEd25519KeyPair();
    const signed = await signWebhook('discord', '{"type":1}', { secret: privateKeyHex });
    const badTs = await verifyWebhook(
      'discord',
      signed.body,
      { ...signed.headers, 'X-Signature-Timestamp': 'not-a-number' },
      { secret: publicKeyHex, toleranceSeconds: 300 }
    );
    assert.equal(badTs.valid, false);
    assert.equal(badTs.code, 'INVALID_TIMESTAMP');
  });

  it('Twilio returns effectiveUrl with bodySHA256 and rejects JSON verification if bodySHA256 is missing', async () => {
    const k = 'unit_twilio_key';
    const baseUrl = 'https://example.com/twilio';
    const body = JSON.stringify({ status: 'sent' });

    const signed = await signWebhook('twilio', body, { secret: k, url: baseUrl });
    assert.ok(signed.url?.includes('bodySHA256='));

    const ok = await verifyWebhook('twilio', body, signed.headers, { secret: k, url: signed.url });
    assert.equal(ok.valid, true);

    const missingSha = await verifyWebhook('twilio', body, signed.headers, { secret: k, url: baseUrl });
    assert.equal(missingSha.valid, false);
    assert.equal(missingSha.code, 'SIGNATURE_MISMATCH');
  });

  it('MemoryIdempotencyStore enforces maxEntries cap with oldest-entry eviction', () => {
    const store = new MemoryIdempotencyStore({ maxEntries: 3 });
    assert.equal(store.acquire('k1', 60), true);
    assert.equal(store.acquire('k2', 60), true);
    assert.equal(store.acquire('k3', 60), true);
    assert.equal(store.acquire('k4', 60), true);
    assert.equal(store.size(), 3);
    assert.equal(store.acquire('k2', 60), false);
    assert.equal(store.acquire('k1', 60), true);
  });

  it('recorder redacts x-gitlab-token on disk while forwarding real headers to --forward', async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'hookspec-rec-v13-'));
    let forwardedValue = '';

    const downstream = createServer((req: IncomingMessage, res: ServerResponse) => {
      forwardedValue = String(req.headers['x-gitlab-token'] ?? '');
      res.writeHead(200);
      res.end('ok');
    });
    await new Promise<void>((r) => downstream.listen(0, '127.0.0.1', () => r()));
    const dAddr = downstream.address();
    const dPort = typeof dAddr === 'object' && dAddr ? dAddr.port : 0;

    try {
      const rec = await startRecorder({ port: 0, outDir: tmpDir, forwardUrl: `http://127.0.0.1:${dPort}/hook` });
      try {
        const res = await fetch(`http://127.0.0.1:${rec.port}/hook`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Gitlab-Token': 'forwarded-val-123' },
          body: '{"object_kind":"push"}',
        });
        assert.equal(res.status, 200);
      } finally {
        await rec.close();
      }

      assert.equal(forwardedValue, 'forwarded-val-123');
      const files = readdirSync(tmpDir).filter((f) => f.endsWith('.json'));
      const saved = JSON.parse(readFileSync(join(tmpDir, files[0]!), 'utf8')) as { headers: Record<string, string> };
      assert.equal(saved.headers['x-gitlab-token'], '[REDACTED]');
    } finally {
      await new Promise<void>((r) => {
        downstream.close(() => r());
        downstream.closeAllConnections();
      });
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('diagnoseChaosReport produces actionable remediation advice for failed scenarios', async () => {
    const buggyFetch: typeof fetch = async () => new Response('ok', { status: 200 });
    const report = await runChaosSuite({
      provider: 'stripe',
      url: 'https://example.com/webhooks',
      secret: 'unit_doctor_key',
      scenarios: ['valid', 'invalid-signature', 'expired-timestamp'],
      fetchFn: buggyFetch,
    });
    const advice = diagnoseChaosReport(report);
    assert.equal(advice.length, 2);
    assert.ok(advice.some((a) => a.scenario === 'invalid-signature' && a.remediation.includes('createWebhookHandler')));
    assert.ok(advice.some((a) => a.scenario === 'expired-timestamp' && a.remediation.includes('toleranceSeconds')));
  });

  it('CommonJS subpath exports (./chaos and ./fixtures) resolve cleanly', () => {
    const require = createRequire(import.meta.url);
    const chaosCjs = require('../../cjs/chaos/index.cjs') as { runChaosSuite?: unknown };
    const fixturesCjs = require('../../cjs/fixtures/index.cjs') as { createWebhookFixture?: unknown };
    assert.equal(typeof chaosCjs.runChaosSuite, 'function');
    assert.equal(typeof fixturesCjs.createWebhookFixture, 'function');
  });
});
