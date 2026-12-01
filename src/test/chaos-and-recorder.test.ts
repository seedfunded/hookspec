import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  formatChaosJUnitXml,
  formatChaosReport,
  runChaosSuite,
  signWebhook,
  verifyNodeRequest,
} from '../index.js';
import { replayFixtures, startRecorder } from '../recorder/index.js';

function readRawBody(req: IncomingMessage): Promise<string> {
  return new Promise((res, rej) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => res(Buffer.concat(chunks).toString('utf8')));
    req.on('error', rej);
  });
}

async function withServer(
  handler: (req: IncomingMessage, res: ServerResponse) => Promise<void> | void,
  fn: (url: string) => Promise<void>
): Promise<void> {
  const server = createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((err) => {
      res.writeHead(500);
      res.end(String(err));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  try {
    await fn(`http://127.0.0.1:${port}/webhooks`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

describe('hookspec — Chaos Suite & Record/Replay integration', () => {
  it('passes all 8 default chaos scenarios against a hardened Stripe endpoint', async () => {
    const secret = 'test_chaos_stripe_key';
    const seenIds = new Set<string>();

    await withServer(
      async (req, res) => {
        const raw = await readRawBody(req);
        const result = await verifyNodeRequest('stripe', req, raw, { secret });
        if (!result.valid) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: result.code }));
          return;
        }
        const parsed = JSON.parse(raw) as { id?: string };
        const duplicate = parsed.id ? seenIds.has(parsed.id) : false;
        if (parsed.id) seenIds.add(parsed.id);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ received: true, duplicate }));
      },
      async (url) => {
        const report = await runChaosSuite({ provider: 'stripe', url, secret });
        assert.equal(report.passed, true, formatChaosReport(report, false));
        assert.equal(report.failedCount, 0);
        assert.equal(report.passedCount, 10);
        assert.match(formatChaosReport(report, false), /PASSED/);
        assert.match(formatChaosJUnitXml(report), /<testsuite name="hookspec\.stripe" tests="10" failures="0"/);
      }
    );
  });

  it('catches an insecure endpoint that skips signature verification', async () => {
    const secret = 'test_chaos_insecure_key';

    await withServer(
      async (req, res) => {
        await readRawBody(req);
        res.writeHead(200);
        res.end('ok');
      },
      async (url) => {
        const report = await runChaosSuite({
          provider: 'stripe',
          url,
          secret,
          scenarios: ['valid', 'invalid-signature', 'tampered-body', 'missing-signature'],
        });
        assert.equal(report.passed, false);
        assert.equal(report.passedCount, 1);
        assert.equal(report.failedCount, 3);
      }
    );
  });

  it('records webhooks with redacted sensitive headers and replays them with fresh signatures', async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'hookspec-test-'));
    const secret = 'test_github_replay_key';
    let replayedCount = 0;

    try {
      const recorder = await startRecorder({ port: 0, outDir: tmpDir });
      try {
        const payload = JSON.stringify({ ref: 'refs/heads/main', commits: [] });
        const signed = await signWebhook('github', payload, { secret: 'old_key' });
        const recordRes = await fetch(`http://127.0.0.1:${recorder.port}/hook`, {
          method: 'POST',
          headers: { ...signed.headers, Authorization: 'Bearer sample-redacted' },
          body: signed.body,
        });
        assert.equal(recordRes.status, 200);
      } finally {
        await recorder.close();
      }

      const files = readdirSync(tmpDir).filter((f) => f.endsWith('.json'));
      assert.equal(files.length, 1);
      const saved = JSON.parse(readFileSync(join(tmpDir, files[0]!), 'utf8')) as {
        headers: Record<string, string>;
      };
      assert.equal(saved.headers['authorization'], '[REDACTED]');

      await withServer(
        async (req, res) => {
          const raw = await readRawBody(req);
          const verified = await verifyNodeRequest('github', req, raw, { secret });
          if (!verified.valid) { res.writeHead(401); res.end('invalid'); return; }
          replayedCount++;
          res.writeHead(200);
          res.end('ok');
        },
        async (url) => {
          const results = await replayFixtures({
            targetPath: tmpDir, url, resignProvider: 'github', secret,
          });
          assert.equal(results.length, 1);
          assert.equal(results[0]!.ok, true);
          assert.equal(replayedCount, 1);
        }
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
