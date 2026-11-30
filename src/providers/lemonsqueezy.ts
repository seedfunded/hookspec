import {
  bytesToHex,
  bytesToUtf8,
  getHeader,
  hmacSign,
  normalizeHeaders,
  nowUnixSeconds,
  timingSafeEqualStrings,
  toBytes,
} from '../crypto.js';
import type { HeaderInput, ProviderAdapter, SignedWebhook, SignOptions, VerifyOptions, VerifyResult } from '../types.js';

export const lemonSqueezyProvider: ProviderAdapter = {
  id: 'lemonsqueezy',
  aliases: ['lemonsqueezy'],
  displayName: 'Lemon Squeezy',
  signatureHeader: 'x-signature',
  supportsTimestamp: false,
  defaultToleranceSeconds: 0,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const mac = await hmacSign('SHA-256', options.secret, toBytes(payload));

    return {
      provider: 'lemonsqueezy',
      body,
      timestamp,
      headers: {
        'Content-Type': 'application/json',
        'X-Signature': bytesToHex(mac),
        'X-Event-Name': options.event ?? 'order_created',
      },
    };
  },

  async verify(
    payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult> {
    const map = normalizeHeaders(headers);
    const rawSig = getHeader(map, 'x-signature');
    if (!rawSig) {
      return {
        valid: false,
        provider: 'lemonsqueezy',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing X-Signature header.',
      };
    }

    const candidate = rawSig.toLowerCase();
    const secrets = Array.isArray(options.secret) ? options.secret : [options.secret];
    const bodyBytes = toBytes(payload);

    for (let i = 0; i < secrets.length; i++) {
      const expected = bytesToHex(await hmacSign('SHA-256', secrets[i]!, bodyBytes));
      if (timingSafeEqualStrings(expected, candidate)) {
        return {
          valid: true,
          provider: 'lemonsqueezy',
          matchedSecretIndex: i,
        };
      }
    }

    return {
      valid: false,
      provider: 'lemonsqueezy',
      code: 'SIGNATURE_MISMATCH',
      reason: 'Lemon Squeezy X-Signature did not match computed HMAC-SHA256 digest.',
    };
  },
};
