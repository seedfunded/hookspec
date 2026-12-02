import type { Readable } from 'node:stream';
import { bytesToUtf8, normalizeSecrets } from '../crypto.js';
import { getProvider } from '../providers/index.js';
import type { HeaderInput, ProviderId, VerifyOptions, VerifyResult } from '../types.js';

export const DEFAULT_MAX_BODY_BYTES = 1_048_576; // 1 MiB

export class PayloadTooLargeError extends Error {
  readonly maxBytes: number;
  constructor(maxBytes: number) {
    super(`Webhook payload exceeded maximum allowed size of ${maxBytes} bytes.`);
    this.name = 'PayloadTooLargeError';
    this.maxBytes = maxBytes;
  }
}

export interface VerifiedWebRequest extends VerifyResult {
  rawBody: string;
}

async function readBoundedWebBody(request: Request, maxBytes: number): Promise<Uint8Array> {
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
  }

  const cloned = request.clone();
  if (!cloned.body) {
    return new Uint8Array(0);
  }

  const reader = cloned.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        // Do NOT await reader.cancel() on a tee'd Request.clone() stream —
        // WHATWG ReadableStream.tee() waits for both branches to cancel/close.
        void reader.cancel().catch(() => {});
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

/**
 * Verifies a standard Web Request (Next.js App Router, Hono, Cloudflare Workers, Bun, Deno).
 * Enforces fail-closed secret checks and a bounded body size (default 1 MiB) before verifying.
 */
export async function verifyWebRequest(
  provider: ProviderId | string,
  request: Request,
  options: VerifyOptions
): Promise<VerifiedWebRequest> {
  const adapter = getProvider(provider);
  const validSecrets = normalizeSecrets(options.secret);
  if (validSecrets.length === 0) {
    return {
      valid: false,
      provider: adapter.id,
      code: 'INVALID_KEY',
      reason: 'Verification secret is empty or missing. Failing closed.',
      rawBody: '',
    };
  }

  const maxBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  let bodyBytes: Uint8Array;
  try {
    bodyBytes = await readBoundedWebBody(request, maxBytes);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return {
        valid: false,
        provider: adapter.id,
        code: 'PAYLOAD_TOO_LARGE',
        reason: err.message,
        rawBody: '',
      };
    }
    throw err;
  }

  const rawBody = bytesToUtf8(bodyBytes);
  const result = await adapter.verify(bodyBytes, request.headers, {
    ...options,
    secret: validSecrets,
    url: options.url ?? request.url,
  });
  return { ...result, rawBody };
}

export interface NodeLikeRequest {
  headers: HeaderInput;
  url?: string;
}

/**
 * Safely buffers a Node.js IncomingMessage/Readable stream into a Buffer with a strict byte limit.
 * Throws `PayloadTooLargeError` immediately if the incoming stream exceeds `maxBytes` (default 1 MiB).
 */
export function readRawBody(
  req: Readable,
  options: { maxBytes?: number } = {}
): Promise<Buffer> {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BODY_BYTES;
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      if (typeof req.destroy === 'function') {
        req.destroy();
      }
      reject(err);
    };

    const onData = (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      total += buf.byteLength;
      if (total > maxBytes) {
        fail(new PayloadTooLargeError(maxBytes));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks, total));
    };

    const onError = (err: Error) => fail(err);

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
  });
}

/**
 * Verifies a Node.js IncomingMessage (Express, Fastify, Koa, node:http) given the raw body Buffer/string.
 * Enforces fail-closed secret validation and optional maxBodyBytes limits.
 */
export async function verifyNodeRequest(
  provider: ProviderId | string,
  req: NodeLikeRequest,
  rawBody: string | Uint8Array,
  options: VerifyOptions
): Promise<VerifyResult> {
  const adapter = getProvider(provider);
  const validSecrets = normalizeSecrets(options.secret);
  if (validSecrets.length === 0) {
    return {
      valid: false,
      provider: adapter.id,
      code: 'INVALID_KEY',
      reason: 'Verification secret is empty or missing. Failing closed.',
    };
  }

  const maxBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const byteLen =
    typeof rawBody === 'string' ? Buffer.byteLength(rawBody, 'utf8') : rawBody.byteLength;
  if (byteLen > maxBytes) {
    return {
      valid: false,
      provider: adapter.id,
      code: 'PAYLOAD_TOO_LARGE',
      reason: `Webhook payload (${byteLen} bytes) exceeded maximum allowed size of ${maxBytes} bytes.`,
    };
  }

  return adapter.verify(rawBody, req.headers, {
    ...options,
    secret: validSecrets,
  });
}
