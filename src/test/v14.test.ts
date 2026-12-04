import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createIdempotencyGuard,
  MemoryIdempotencyStore,
  runChaosSuite,
  runConfigTests,
  verifyWebhook,
  type IdempotencyStore,
} from '../index.js';
import { replayFixtures } from '../recorder/index.js';

describe('hookspec v1.4.0 — two-phase lease idempotency, Twilio URL propagation, lossless replay & config filter', () => {
  it('two-phase lease-then-commit acquires short lease while processing and commits full TTL on completion', async () => {
    const store = new MemoryIdempotencyStore();
    const calls: Array<{ op: string; ttl: number }> = [];
    const trackedStore: IdempotencyStore = {
      acquire(k, ttl) { calls.push({ op: 'acquire', ttl }); return store.acquire(k, ttl); },
      commit(k, ttl) { calls.push({ op: 'commit', ttl }); return store.commit(k, ttl); },
      release(k) { calls.push({ op: 'release', ttl: 0 }); return store.release(k); },
    };

    const guard = createIdempotencyGuard({ store: trackedStore, leaseSeconds: 15, ttlSeconds: 86_400 });
    let statusMidFlight: string | null = null;
    const res = await guard.run('evt_lease_1', async () => {
      statusMidFlight = store.getStatus('evt_lease_1');
      return 'ok';
    });

    assert.equal(res.duplicate, false);
    assert.equal(statusMidFlight, 'processing');
    assert.equal(store.getStatus('evt_lease_1'), 'done');
    assert.deepEqual(calls, [{ op: 'acquire', ttl: 15 }, { op: 'commit', ttl: 86_400 }]);
  });

  it('simulated mid-handler crash recovers once short lease expires instead of dropping event for 24h', async () => {
    const store = new MemoryIdempotencyStore();
    assert.equal(store.acquire('evt_crash_1', 0.05), true);
    assert.equal(store.getStatus('evt_crash_1'), 'processing');
    assert.equal(store.acquire('evt_crash_1', 0.05), false);

    await new Promise((r) => setTimeout(r, 70));

    const guard = createIdempotencyGuard({ store, leaseSeconds: 5, ttlSeconds: 3600 });
    const recovered = await guard.run('evt_crash_1', async () => 'recovered');
    assert.equal(recovered.duplicate, false);
    assert.equal(recovered.value, 'recovered');
    assert.equal(store.getStatus('evt_crash_1'), 'done');
  });

  it('runChaosSuite propagates Twilio signed.url (with bodySHA256) for JSON payloads', async () => {
    const key = 'twilio_chaos_json_key';
    const seenUrls: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      seenUrls.push(url);
      const res = await verifyWebhook('twilio', String(init?.body ?? ''), init?.headers as Record<string, string>, { secret: key, url });
      return new Response(res.valid ? 'ok' : res.code, { status: res.valid ? 200 : 400 });
    };

    const report = await runChaosSuite({
      provider: 'twilio',
      url: 'https://example.com/webhooks/twilio-json',
      secret: key,
      body: JSON.stringify({ event: 'delivered' }),
      scenarios: ['valid', 'raw-body-whitespace'],
      fetchFn: mockFetch,
    });

    assert.equal(report.passed, true);
    assert.ok(seenUrls.every((u) => u.includes('bodySHA256=')));
  });

  it('replayFixtures preserves exact non-UTF-8 raw bytes via bodyBase64', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'hookspec-lossless-'));
    const file = join(dir, '001_binary.json');
    const rawBytes = new Uint8Array([0xff, 0xfe, 0x00, 0x41, 0x42, 0x80]);

    try {
      writeFileSync(
        file,
        JSON.stringify({
          version: 1,
          recordedAt: new Date().toISOString(),
          method: 'POST',
          path: '/hook',
          headers: { 'content-type': 'application/octet-stream' },
          body: Buffer.from(rawBytes).toString('utf8'),
          bodyBase64: Buffer.from(rawBytes).toString('base64'),
        }),
        'utf8'
      );

      let receivedBytes: Uint8Array | null = null;
      const mockFetch: typeof fetch = async (_url, init) => {
        if (init?.body instanceof Uint8Array) receivedBytes = new Uint8Array(init.body);
        return new Response('ok', { status: 200 });
      };

      const res = await replayFixtures({ targetPath: file, url: 'https://example.com/hook', fetchFn: mockFetch });
      assert.equal(res[0]!.ok, true);
      assert.deepEqual(receivedBytes, rawBytes);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('runConfigTests supports --filter matching endpoint name, provider, or URL', async () => {
    const config = {
      endpoints: [
        { name: 'Stripe billing', provider: 'stripe', url: 'https://a.test/s', secret: 'k1', scenarios: ['valid' as const] },
        { name: 'GitHub push', provider: 'github', url: 'https://a.test/g', secret: 'k2', scenarios: ['valid' as const] },
      ],
    };
    const okFetch: typeof fetch = async () => new Response('ok', { status: 200 });

    const filtered = await runConfigTests(config, { fetchFn: okFetch, filter: 'github' });
    assert.equal(filtered.totalEndpoints, 1);
    assert.equal(filtered.reports[0]!.name, 'GitHub push');

    await assert.rejects(() => runConfigTests(config, { fetchFn: okFetch, filter: 'nonexistent' }), /matched --filter/);
  });
});
