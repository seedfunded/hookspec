import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { PayloadTooLargeError, readRawBody } from '../adapters/index.js';
import { getProvider } from '../providers/index.js';
import type { ProviderId } from '../types.js';

export interface RecordedWebhook {
  version: 1;
  recordedAt: string;
  method: string;
  path: string;
  headers: Record<string, string>;
  body: string;
  /** Present when the captured payload contained non-UTF-8 bytes so replay stays byte-lossless. */
  bodyBase64?: string;
}

const HOP_BY_HOP_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'keep-alive',
  'transfer-encoding',
]);

const REDACTED_HEADERS = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'proxy-authorization',
  'x-api-key',
  'x-gitlab-token',
]);

function extractHeaders(
  raw: IncomingMessage['headers'],
  redactSensitive: boolean
): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    const lower = k.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) continue;
    clean[lower] =
      redactSensitive && REDACTED_HEADERS.has(lower)
        ? '[REDACTED]'
        : Array.isArray(v)
          ? v.join(', ')
          : v;
  }
  return clean;
}

export interface RecordOptions {
  port: number;
  outDir: string;
  forwardUrl?: string;
  /** Maximum request body size in bytes (default: 5 MiB). */
  maxBodyBytes?: number;
  onRecord?: (filePath: string, item: RecordedWebhook) => void;
}

export interface RecorderHandle {
  server: Server;
  port: number;
  close: () => Promise<void>;
}

export async function startRecorder(options: RecordOptions): Promise<RecorderHandle> {
  const outDir = resolve(options.outDir);
  const maxBodyBytes = options.maxBodyBytes ?? 5 * 1024 * 1024;
  mkdirSync(outDir, { recursive: true });
  let counter = 0;

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const rawBuffer = await readRawBody(req, { maxBytes: maxBodyBytes });
      const body = rawBuffer.toString('utf8');
      const isLosslessUtf8 = Buffer.compare(Buffer.from(body, 'utf8'), rawBuffer) === 0;
      const diskHeaders = extractHeaders(req.headers, true);
      const forwardHeaders = extractHeaders(req.headers, false);
      const item: RecordedWebhook = {
        version: 1,
        recordedAt: new Date().toISOString(),
        method: req.method ?? 'POST',
        path: req.url ?? '/',
        headers: diskHeaders,
        body,
        ...(isLosslessUtf8 ? {} : { bodyBase64: rawBuffer.toString('base64') }),
      };

      counter++;
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const filePath = join(outDir, `${String(counter).padStart(3, '0')}_${stamp}.json`);
      writeFileSync(filePath, JSON.stringify(item, null, 2) + '\n', 'utf8');
      options.onRecord?.(filePath, item);

      if (options.forwardUrl) {
        const forwarded = await fetch(options.forwardUrl, {
          method: item.method,
          headers: forwardHeaders,
          redirect: 'manual',
          body:
            item.method === 'GET' || item.method === 'HEAD'
              ? undefined
              : new Uint8Array(rawBuffer),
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
      if (err instanceof PayloadTooLargeError) {
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'PAYLOAD_TOO_LARGE', message: err.message }));
        return;
      }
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
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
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
    const rawBytes = recorded.bodyBase64
      ? new Uint8Array(Buffer.from(recorded.bodyBase64, 'base64'))
      : null;
    let payload: string | Uint8Array = rawBytes ?? recorded.body;
    let targetUrl = options.url;

    if (options.resignProvider) {
      if (!options.secret) {
        throw new Error('Re-signing during replay requires --secret (or HOOKSPEC_SECRET).');
      }
      const adapter = getProvider(options.resignProvider);
      const signed = await adapter.sign(payload, {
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
      if (!rawBytes) payload = signed.body;
      if (signed.url) targetUrl = signed.url;
    }

    const bodyToSend =
      payload instanceof Uint8Array
        ? new Uint8Array(payload)
        : payload;

    const res = await fetchFn(targetUrl, {
      method: recorded.method || 'POST',
      headers,
      redirect: 'manual',
      body: bodyToSend,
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
