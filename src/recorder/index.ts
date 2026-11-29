import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { getProvider } from '../providers/index.js';
import type { ProviderId } from '../types.js';

export interface RecordedWebhook {
  version: 1;
  recordedAt: string;
  method: string;
  path: string;
  headers: Record<string, string>;
  body: string;
}

const REDACTED_HEADERS = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'proxy-authorization',
  'x-api-key',
]);

function sanitizeHeaders(raw: IncomingMessage['headers']): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    const lower = k.toLowerCase();
    if (lower === 'host' || lower === 'content-length' || lower === 'connection') continue;
    clean[lower] = REDACTED_HEADERS.has(lower)
      ? '[REDACTED]'
      : Array.isArray(v)
        ? v.join(', ')
        : v;
  }
  return clean;
}

function readStream(req: IncomingMessage): Promise<string> {
  return new Promise((res, rej) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => res(Buffer.concat(chunks).toString('utf8')));
    req.on('error', rej);
  });
}

export interface RecordOptions {
  port: number;
  outDir: string;
  forwardUrl?: string;
  onRecord?: (filePath: string, item: RecordedWebhook) => void;
}

export interface RecorderHandle {
  server: Server;
  port: number;
  close: () => Promise<void>;
}

export async function startRecorder(options: RecordOptions): Promise<RecorderHandle> {
  const outDir = resolve(options.outDir);
  mkdirSync(outDir, { recursive: true });
  let counter = 0;

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const body = await readStream(req);
      const headers = sanitizeHeaders(req.headers);
      const item: RecordedWebhook = {
        version: 1,
        recordedAt: new Date().toISOString(),
        method: req.method ?? 'POST',
        path: req.url ?? '/',
        headers,
        body,
      };

      counter++;
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const filePath = join(outDir, `${String(counter).padStart(3, '0')}_${stamp}.json`);
      writeFileSync(filePath, JSON.stringify(item, null, 2) + '\n', 'utf8');
      options.onRecord?.(filePath, item);

      if (options.forwardUrl) {
        const forwarded = await fetch(options.forwardUrl, {
          method: item.method,
          headers,
          body: item.method === 'GET' || item.method === 'HEAD' ? undefined : body,
        });
        const text = await forwarded.text();
        res.writeHead(forwarded.status, {
          'Content-Type': forwarded.headers.get('content-type') ?? 'text/plain',
        });
        res.end(text);
        return;
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ recorded: true, file: filePath }));
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    }
  });

  await new Promise<void>((res, rej) => {
    server.once('error', rej);
    server.listen(options.port, '127.0.0.1', () => res());
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : options.port;

  return {
    server,
    port: actualPort,
    close: () =>
      new Promise<void>((res, rej) => {
        server.close((err) => (err ? rej(err) : res()));
      }),
  };
}

export interface ReplayOptions {
  targetPath: string;
  url: string;
  resignProvider?: ProviderId | string;
  secret?: string;
  fetchFn?: typeof fetch;
}

export interface ReplayItemResult {
  file: string;
  statusCode: number;
  ok: boolean;
  durationMs: number;
}

export async function replayFixtures(options: ReplayOptions): Promise<ReplayItemResult[]> {
  const resolved = resolve(options.targetPath);
  const stat = statSync(resolved);
  const files = stat.isDirectory()
    ? readdirSync(resolved)
        .filter((f) => f.endsWith('.json'))
        .sort()
        .map((f) => join(resolved, f))
    : [resolved];

  const fetchFn = options.fetchFn ?? globalThis.fetch;
  const results: ReplayItemResult[] = [];

  for (const file of files) {
    const start = Date.now();
    const recorded = JSON.parse(readFileSync(file, 'utf8')) as RecordedWebhook;
    let headers: Record<string, string> = { ...recorded.headers };
    let body = recorded.body;

    if (options.resignProvider) {
      if (!options.secret) {
        throw new Error('Re-signing during replay requires --secret.');
      }
      const adapter = getProvider(options.resignProvider);
      const signed = await adapter.sign(body, {
        secret: options.secret,
        url: options.url,
      });
      const signedLower = new Set(Object.keys(signed.headers).map((k) => k.toLowerCase()));
      const filtered: Record<string, string> = {};
      for (const [k, v] of Object.entries(headers)) {
        if (!signedLower.has(k.toLowerCase())) {
          filtered[k] = v;
        }
      }
      headers = { ...filtered, ...signed.headers };
      body = signed.body;
    }

    const res = await fetchFn(options.url, {
      method: recorded.method || 'POST',
      headers,
      body,
    });
    await res.text();
    results.push({
      file,
      statusCode: res.status,
      ok: res.status >= 200 && res.status < 300,
      durationMs: Date.now() - start,
    });
  }

  return results;
}
