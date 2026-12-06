import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  DEFAULT_MAX_BODY_BYTES,
  PayloadTooLargeError,
  readRawBody,
  verifyNodeRequest,
  verifyWebRequest,
} from '../adapters/index.js';
import { createIdempotencyGuard, type IdempotencyGuard, type IdempotencyStore } from '../idempotency/index.js';
import type { ProviderId, VerifyResult } from '../types.js';

export interface WebhookHandlerContext<TBody = unknown> {
  provider: VerifyResult['provider'];
  /** Extracted provider event name/type when available (e.g. 'payment_intent.succeeded', 'push'). */
  eventName?: string;
  rawBody: string;
  payload: TBody;
  headers: Headers;
  verification: VerifyResult;
}

export type WebhookEventCallback<TBody = unknown> = (
  ctx: WebhookHandlerContext<TBody>
) => Promise<Response | void> | Response | void;

export interface CreateWebhookHandlerOptions<TBody = unknown> {
  provider: ProviderId | string;
  secret: string | string[];
  toleranceSeconds?: number;
  url?: string;
  /** Maximum request body size in bytes (default: 1 MiB). Oversized bodies return HTTP 413. */
  maxBodyBytes?: number;
  /** Optional idempotency store (or `true` to use an isolated in-memory TTL store). */
  idempotency?: boolean | { store?: IdempotencyStore; ttlSeconds?: number; leaseSeconds?: number };
  /** Extract a unique delivery/event key for idempotency deduplication. */
  getIdempotencyKey?: (ctx: WebhookHandlerContext<TBody>) => string | undefined;
  /** Optional custom event name extractor for declarative `on` routing. */
  getEventName?: (ctx: { headers: Headers; payload: TBody }) => string | undefined;
  /** Declarative event router keyed by event name (supports `'*'` wildcard fallback). */
  on?: Record<string, WebhookEventCallback<TBody>>;
  /** Catch-all handler invoked when no matching `on[eventName]` route is defined. */
  onEvent?: WebhookEventCallback<TBody>;
  /** Optional hook for logging verification failures server-side without leaking details to callers. */
  onRejected?: (result: VerifyResult, request: Request) => Promise<void> | void;
  /** Optional error handler when a route callback throws (after releasing any idempotency lease). */
  onError?: (
    error: unknown,
    ctx: WebhookHandlerContext<TBody>
  ) => Promise<Response | void> | Response | void;
}

export function extractEventName(headers: Headers, payload: unknown): string | undefined {
  const fromHeader =
    headers.get('x-github-event') ??
    headers.get('x-shopify-topic') ??
    headers.get('x-event-name') ??
    headers.get('x-gitlab-event') ??
    headers.get('linear-event');
  if (fromHeader && fromHeader.trim().length > 0) return fromHeader.trim();

  if (payload && typeof payload === 'object') {
    const obj = payload as Record<string, unknown>;
    if (typeof obj.event_type === 'string' && obj.event_type.length > 0) return obj.event_type;
    if (typeof obj.type === 'string' && obj.type.length > 0) {
      if (obj.type === 'event_callback' && obj.event && typeof obj.event === 'object') {
        const inner = (obj.event as Record<string, unknown>).type;
        if (typeof inner === 'string' && inner.length > 0) return inner;
      }
      return obj.type;
    }
    if (typeof obj.event_name === 'string' && obj.event_name.length > 0) return obj.event_name;
  }
  return undefined;
}

function defaultIdempotencyKey(ctx: WebhookHandlerContext<unknown>): string | undefined {
  const headerKey =
    ctx.headers.get('webhook-id') ??
    ctx.headers.get('svix-id') ??
    ctx.headers.get('x-github-delivery') ??
    ctx.headers.get('x-shopify-webhook-id') ??
    ctx.headers.get('linear-delivery') ??
    ctx.headers.get('x-gitlab-event-uuid');
  if (headerKey) return headerKey;

  if (ctx.payload && typeof ctx.payload === 'object') {
    const obj = ctx.payload as Record<string, unknown>;
    if (typeof obj.id === 'string' && obj.id.length > 0) return obj.id;
    if (typeof obj.event_id === 'string' && obj.event_id.length > 0) return obj.event_id;
    if (typeof obj.MessageSid === 'string' && obj.MessageSid.length > 0) return obj.MessageSid;
    if (typeof obj.SmsSid === 'string' && obj.SmsSid.length > 0) return obj.SmsSid;
    if (typeof obj.CallSid === 'string' && obj.CallSid.length > 0) return obj.CallSid;
    if (obj.meta && typeof obj.meta === 'object') {
      const meta = obj.meta as Record<string, unknown>;
      if (typeof meta.webhook_id === 'string' && meta.webhook_id.length > 0) {
        return meta.webhook_id;
      }
    }
  }
  return undefined;
}

function parseWebhookPayload<TBody>(rawBody: string, contentType: string): TBody {
  if (contentType.includes('application/x-www-form-urlencoded')) {
    return Object.fromEntries(new URLSearchParams(rawBody)) as unknown as TBody;
  }
  try {
    return JSON.parse(rawBody) as TBody;
  } catch {
    return rawBody as unknown as TBody;
  }
}

function resolveCallback<TBody>(
  options: Pick<CreateWebhookHandlerOptions<TBody>, 'on' | 'onEvent'>,
  eventName?: string
): WebhookEventCallback<TBody> | undefined {
  if (options.on) {
    if (eventName && Object.prototype.hasOwnProperty.call(options.on, eventName)) {
      return options.on[eventName];
    }
    if (Object.prototype.hasOwnProperty.call(options.on, '*')) {
      return options.on['*'];
    }
  }
  return options.onEvent;
}

interface SharedDispatchOptions<TBody> {
  getEventName?: CreateWebhookHandlerOptions<TBody>['getEventName'];
  getIdempotencyKey?: CreateWebhookHandlerOptions<TBody>['getIdempotencyKey'];
  on?: CreateWebhookHandlerOptions<TBody>['on'];
  onEvent?: CreateWebhookHandlerOptions<TBody>['onEvent'];
  onError?: CreateWebhookHandlerOptions<TBody>['onError'];
}

async function dispatchVerifiedWebhook<TBody>(
  options: SharedDispatchOptions<TBody>,
  guard: IdempotencyGuard | null,
  headers: Headers,
  rawBody: string,
  verification: VerifyResult,
  catchUnhandledErrors: boolean
): Promise<Response> {
  const payload = parseWebhookPayload<TBody>(rawBody, headers.get('content-type') ?? '');
  const eventName = options.getEventName
    ? options.getEventName({ headers, payload })
    : extractEventName(headers, payload);

  const ctx: WebhookHandlerContext<TBody> = {
    provider: verification.provider,
    eventName,
    rawBody,
    payload,
    headers,
    verification,
  };

  const callback = resolveCallback(options, eventName);
  const execute = async (): Promise<Response> => {
    const response = callback ? await callback(ctx) : undefined;
    return response ?? Response.json({ received: true }, { status: 200 });
  };

  try {
    if (guard) {
      const key = options.getIdempotencyKey
        ? options.getIdempotencyKey(ctx)
        : defaultIdempotencyKey(ctx);
      if (key) {
        const outcome = await guard.run(key, execute);
        if (outcome.duplicate) {
          return Response.json({ received: true, duplicate: true }, { status: 200 });
        }
        return outcome.value;
      }
    }
    return await execute();
  } catch (err) {
    if (options.onError) {
      const custom = await options.onError(err, ctx);
      if (custom) return custom;
      return Response.json({ error: 'INTERNAL_ERROR' }, { status: 500 });
    }
    if (catchUnhandledErrors) {
      return Response.json({ error: 'INTERNAL_ERROR' }, { status: 500 });
    }
    throw err;
  }
}

function reconstructNodeUrl(req: IncomingMessage): string | undefined {
  const host = req.headers.host;
  if (!host || !req.url) return undefined;
  const rawProto = req.headers['x-forwarded-proto'];
  const protoStr = Array.isArray(rawProto) ? rawProto[0] : rawProto;
  const proto = protoStr?.split(',')[0]?.trim().toLowerCase() === 'https' ? 'https' : 'http';
  return `${proto}://${host}${req.url}`;
}

/**
 * Creates a zero-dependency Web Standard `(request: Request) => Promise<Response>` webhook handler
 * for Next.js App Router, Hono, Cloudflare Workers, Bun, and Deno.
 */
export function createWebhookHandler<TBody = unknown>(
  options: CreateWebhookHandlerOptions<TBody>
): (request: Request) => Promise<Response> {
  const guard = options.idempotency
    ? createIdempotencyGuard(
        typeof options.idempotency === 'object' ? options.idempotency : {}
      )
    : null;

  return async (request: Request): Promise<Response> => {
    if (request.method.toUpperCase() !== 'POST') {
      return Response.json(
        { error: 'METHOD_NOT_ALLOWED' },
        { status: 405, headers: { Allow: 'POST' } }
      );
    }

    const verified = await verifyWebRequest(options.provider, request, {
      secret: options.secret,
      toleranceSeconds: options.toleranceSeconds,
      url: options.url,
      maxBodyBytes: options.maxBodyBytes,
    });

    if (!verified.valid) {
      if (options.onRejected) {
        await options.onRejected(verified, request);
      }
      const status = verified.code === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
      return Response.json(
        { error: verified.code ?? 'INVALID_WEBHOOK' },
        { status }
      );
    }

    return dispatchVerifiedWebhook(
      options,
      guard,
      request.headers,
      verified.rawBody,
      verified,
      false
    );
  };
}

export type CreateNodeWebhookHandlerOptions<TBody = unknown> = Omit<
  CreateWebhookHandlerOptions<TBody>,
  'onRejected'
> & {
  onRejected?: (result: VerifyResult, req: IncomingMessage) => Promise<void> | void;
};

/**
 * Creates a zero-dependency Node.js `(req: IncomingMessage, res: ServerResponse) => Promise<void>`
 * webhook handler for `node:http`, Express, Fastify, and Koa. Handles bounded raw-body reading,
 * 405 Method Not Allowed, 413 Payload Too Large, signature verification, two-phase idempotency,
 * safe 500 error fallback, and declarative `on` event routing automatically.
 */
export function createNodeWebhookHandler<TBody = unknown>(
  options: CreateNodeWebhookHandlerOptions<TBody>
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const guard = options.idempotency
    ? createIdempotencyGuard(
        typeof options.idempotency === 'object' ? options.idempotency : {}
      )
    : null;
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = (req.method ?? 'GET').toUpperCase();
    if (method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json', Allow: 'POST' });
      res.end(JSON.stringify({ error: 'METHOD_NOT_ALLOWED' }));
      return;
    }

    const contentLengthHeader = req.headers['content-length'];
    if (contentLengthHeader !== undefined) {
      const declared = Number(Array.isArray(contentLengthHeader) ? contentLengthHeader[0] : contentLengthHeader);
      if (Number.isFinite(declared) && declared > maxBodyBytes) {
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'PAYLOAD_TOO_LARGE' }));
        return;
      }
    }

    let rawBuffer: Buffer;
    try {
      const prebuffered = (req as unknown as { rawBody?: Buffer | string; body?: Buffer }).rawBody;
      if (Buffer.isBuffer(prebuffered)) {
        rawBuffer = prebuffered;
      } else if (typeof prebuffered === 'string') {
        rawBuffer = Buffer.from(prebuffered, 'utf8');
      } else if (Buffer.isBuffer((req as unknown as { body?: unknown }).body)) {
        rawBuffer = (req as unknown as { body: Buffer }).body;
      } else {
        rawBuffer = await readRawBody(req, { maxBytes: maxBodyBytes });
      }
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'PAYLOAD_TOO_LARGE' }));
        return;
      }
      if (!res.headersSent) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'BODY_READ_ERROR' }));
      }
      return;
    }

    if (rawBuffer.byteLength > maxBodyBytes) {
      res.writeHead(413, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'PAYLOAD_TOO_LARGE' }));
      return;
    }

    const effectiveUrl = options.url ?? reconstructNodeUrl(req);
    const verified = await verifyNodeRequest(options.provider, req, rawBuffer, {
      secret: options.secret,
      toleranceSeconds: options.toleranceSeconds,
      url: effectiveUrl,
      maxBodyBytes,
    });

    if (!verified.valid) {
      if (options.onRejected) {
        await options.onRejected(verified, req);
      }
      const status = verified.code === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: verified.code ?? 'INVALID_WEBHOOK' }));
      return;
    }

    const webHeaders = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) continue;
      webHeaders.set(k, Array.isArray(v) ? v.join(', ') : v);
    }

    const finalResponse = await dispatchVerifiedWebhook(
      options,
      guard,
      webHeaders,
      rawBuffer.toString('utf8'),
      verified,
      true
    );

    if (!res.headersSent) {
      const outHeaders: Record<string, string> = {};
      finalResponse.headers.forEach((v, k) => {
        outHeaders[k] = v;
      });
      res.writeHead(finalResponse.status, outHeaders);
      res.end(await finalResponse.text());
    }
  };
}
