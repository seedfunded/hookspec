import { getProvider } from '../providers/index.js';
import type { HeaderInput, ProviderId, VerifyOptions, VerifyResult } from '../types.js';

export interface VerifiedWebRequest extends VerifyResult {
  rawBody: string;
}

/**
 * Verifies a standard Web Request (Next.js App Router, Hono, Cloudflare Workers, Bun, Deno).
 * Clones the request before reading text so downstream handlers can still read the body if needed.
 */
export async function verifyWebRequest(
  provider: ProviderId | string,
  request: Request,
  options: VerifyOptions
): Promise<VerifiedWebRequest> {
  const adapter = getProvider(provider);
  const rawBody = await request.clone().text();
  const result = await adapter.verify(rawBody, request.headers, {
    ...options,
    url: options.url ?? request.url,
  });
  return { ...result, rawBody };
}

export interface NodeLikeRequest {
  headers: HeaderInput;
  url?: string;
}

/**
 * Verifies a Node.js IncomingMessage (Express, Fastify, Koa, node:http) given the raw body Buffer/string.
 */
export async function verifyNodeRequest(
  provider: ProviderId | string,
  req: NodeLikeRequest,
  rawBody: string | Uint8Array,
  options: VerifyOptions
): Promise<VerifyResult> {
  const adapter = getProvider(provider);
  return adapter.verify(rawBody, req.headers, options);
}
