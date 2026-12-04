import { verifyWebRequest } from '../adapters/index.js';
import { createIdempotencyGuard, type IdempotencyStore } from '../idempotency/index.js';
import type { ProviderId, VerifyResult } from '../types.js';

export interface WebhookHandlerContext<TBody = unknown> {
  provider: VerifyResult['provider'];
  rawBody: string;
  payload: TBody;
  headers: Headers;
  verification: VerifyResult;
}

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
  /** Main handler invoked only for verified, non-duplicate deliveries. */
  onEvent: (ctx: WebhookHandlerContext<TBody>) => Promise<Response | void> | Response | void;
  /** Optional hook for logging verification failures server-side without leaking details to callers. */
  onRejected?: (result: VerifyResult, request: Request) => Promise<void> | void;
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
  }
  return undefined;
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

    let payload: TBody;
    const contentType = request.headers.get('content-type') ?? '';
    if (contentType.includes('application/x-www-form-urlencoded')) {
      payload = Object.fromEntries(new URLSearchParams(verified.rawBody)) as unknown as TBody;
    } else {
      try {
        payload = JSON.parse(verified.rawBody) as TBody;
      } catch {
        payload = verified.rawBody as unknown as TBody;
      }
    }

    const ctx: WebhookHandlerContext<TBody> = {
      provider: verified.provider,
      rawBody: verified.rawBody,
      payload,
      headers: request.headers,
      verification: verified,
    };

    if (guard) {
      const key = options.getIdempotencyKey
        ? options.getIdempotencyKey(ctx)
        : defaultIdempotencyKey(ctx);
      if (key) {
        const outcome = await guard.run(key, async () => options.onEvent(ctx));
        if (outcome.duplicate) {
          return Response.json({ received: true, duplicate: true }, { status: 200 });
        }
        return outcome.value ?? Response.json({ received: true }, { status: 200 });
      }
    }

    const response = await options.onEvent(ctx);
    return response ?? Response.json({ received: true }, { status: 200 });
  };
}
