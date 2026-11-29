import {
  bytesToBase64,
  bytesToUtf8,
  getHeader,
  hmacSign,
  normalizeHeaders,
  nowUnixSeconds,
  randomId,
  timingSafeEqualStrings,
  toBytes,
} from '../crypto.js';
import type { HeaderInput, ProviderAdapter, SignedWebhook, SignOptions, VerifyOptions, VerifyResult } from '../types.js';

export const shopifyProvider: ProviderAdapter = {
  id: 'shopify',
  aliases: ['shopify'],
  displayName: 'Shopify',
  signatureHeader: 'x-shopify-hmac-sha256',
  supportsTimestamp: false,
  defaultToleranceSeconds: 0,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const webhookId = options.id ?? randomId('sh_');
    const mac = await hmacSign('SHA-256', options.secret, toBytes(payload));

    return {
      provider: 'shopify',
      body,
      timestamp,
      id: webhookId,
      headers: {
        'Content-Type': 'application/json',
        'X-Shopify-Hmac-Sha256': bytesToBase64(mac),
        'X-Shopify-Topic': options.event ?? 'orders/create',
        'X-Shopify-Shop-Domain': options.shopDomain ?? 'example-store.myshopify.com',
        'X-Shopify-Webhook-Id': webhookId,
        'X-Shopify-API-Version': '2026-10',
      },
    };
  },

  async verify(
    payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult> {
    const map = normalizeHeaders(headers);
    const rawHeader = getHeader(map, 'x-shopify-hmac-sha256');
    if (!rawHeader) {
      return {
        valid: false,
        provider: 'shopify',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing X-Shopify-Hmac-Sha256 header.',
      };
    }

    const secrets = Array.isArray(options.secret) ? options.secret : [options.secret];
    const bodyBytes = toBytes(payload);

    for (let i = 0; i < secrets.length; i++) {
      const expected = bytesToBase64(await hmacSign('SHA-256', secrets[i]!, bodyBytes));
      if (timingSafeEqualStrings(expected, rawHeader)) {
        return {
          valid: true,
          provider: 'shopify',
          matchedSecretIndex: i,
        };
      }
    }

    return {
      valid: false,
      provider: 'shopify',
      code: 'SIGNATURE_MISMATCH',
      reason: 'Shopify Base64 HMAC-SHA256 signature did not match.',
    };
  },
};
