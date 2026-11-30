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

export const vercelProvider: ProviderAdapter = {
  id: 'vercel',
  aliases: ['vercel'],
  displayName: 'Vercel',
  signatureHeader: 'x-vercel-signature',
  supportsTimestamp: false,
  defaultToleranceSeconds: 0,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const mac = await hmacSign('SHA-1', options.secret, toBytes(payload));

    return {
      provider: 'vercel',
      body,
      timestamp,
      headers: {
        'Content-Type': 'application/json',
        'x-vercel-signature': bytesToHex(mac),
      },
    };
  },

  async verify(
    payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult> {
    const map = normalizeHeaders(headers);
    const rawSig = getHeader(map, 'x-vercel-signature');
    if (!rawSig) {
      return {
        valid: false,
        provider: 'vercel',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing x-vercel-signature header.',
      };
    }

    const candidate = rawSig.toLowerCase();
    const secrets = Array.isArray(options.secret) ? options.secret : [options.secret];
    const bodyBytes = toBytes(payload);

    for (let i = 0; i < secrets.length; i++) {
      const expected = bytesToHex(await hmacSign('SHA-1', secrets[i]!, bodyBytes));
      if (timingSafeEqualStrings(expected, candidate)) {
        return {
          valid: true,
          provider: 'vercel',
          matchedSecretIndex: i,
        };
      }
    }

    return {
      valid: false,
      provider: 'vercel',
      code: 'SIGNATURE_MISMATCH',
      reason: 'Vercel x-vercel-signature did not match computed HMAC-SHA1 digest.',
    };
  },
};
