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

export const stripeProvider: ProviderAdapter = {
  id: 'stripe',
  aliases: ['stripe'],
  displayName: 'Stripe',
  signatureHeader: 'stripe-signature',
  supportsTimestamp: true,
  defaultToleranceSeconds: 300,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const signedPayload = `${timestamp}.${body}`;
    const secrets = [options.secret, ...(options.additionalSecrets ?? [])];
    const sigParts: string[] = [];

    for (const secret of secrets) {
      const mac = await hmacSign('SHA-256', secret, signedPayload);
      sigParts.push(`v1=${bytesToHex(mac)}`);
    }

    return {
      provider: 'stripe',
      body,
      timestamp,
      headers: {
        'Content-Type': 'application/json',
        'Stripe-Signature': `t=${timestamp},${sigParts.join(',')}`,
      },
    };
  },

  async verify(
    payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult> {
    const map = normalizeHeaders(headers);
    const rawHeader = getHeader(map, 'stripe-signature');
    if (!rawHeader) {
      return {
        valid: false,
        provider: 'stripe',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing Stripe-Signature header.',
      };
    }

    let timestamp: number | undefined;
    const v1Signatures: string[] = [];

    for (const part of rawHeader.split(',')) {
      const eqIdx = part.indexOf('=');
      if (eqIdx === -1) continue;
      const key = part.slice(0, eqIdx).trim();
      const val = part.slice(eqIdx + 1).trim();
      if (key === 't') {
        if (!/^\d+$/.test(val)) {
          return {
            valid: false,
            provider: 'stripe',
            code: 'INVALID_TIMESTAMP',
            reason: `Invalid Stripe timestamp value: "${val}".`,
          };
        }
        timestamp = Number(val);
      } else if (key === 'v1' && val.length > 0) {
        v1Signatures.push(val.toLowerCase());
      }
    }

    if (timestamp === undefined) {
      return {
        valid: false,
        provider: 'stripe',
        code: 'MISSING_TIMESTAMP',
        reason: 'Stripe-Signature header is missing timestamp (t=...).',
      };
    }

    if (v1Signatures.length === 0) {
      return {
        valid: false,
        provider: 'stripe',
        code: 'INVALID_SIGNATURE_FORMAT',
        reason: 'Stripe-Signature header contains no v1 signatures.',
      };
    }

    const tolerance = options.toleranceSeconds ?? this.defaultToleranceSeconds;
    const now = nowUnixSeconds(options.now);
    if (tolerance > 0) {
      const age = now - timestamp;
      if (age > tolerance) {
        return {
          valid: false,
          provider: 'stripe',
          code: 'TIMESTAMP_EXPIRED',
          reason: `Webhook timestamp is ${age}s old (tolerance: ${tolerance}s).`,
          timestamp,
        };
      }
      if (age < -tolerance) {
        return {
          valid: false,
          provider: 'stripe',
          code: 'TIMESTAMP_FUTURE',
          reason: `Webhook timestamp is ${-age}s in the future (tolerance: ${tolerance}s).`,
          timestamp,
        };
      }
    }

    const rawBody = typeof payload === 'string' ? payload : bytesToUtf8(toBytes(payload));
    const signedPayload = `${timestamp}.${rawBody}`;
    const secrets = Array.isArray(options.secret) ? options.secret : [options.secret];

    for (let i = 0; i < secrets.length; i++) {
      const expected = bytesToHex(await hmacSign('SHA-256', secrets[i]!, signedPayload));
      for (const candidate of v1Signatures) {
        if (timingSafeEqualStrings(expected, candidate)) {
          return {
            valid: true,
            provider: 'stripe',
            timestamp,
            matchedSecretIndex: i,
          };
        }
      }
    }

    return {
      valid: false,
      provider: 'stripe',
      code: 'SIGNATURE_MISMATCH',
      reason: 'Stripe v1 signature did not match the computed HMAC-SHA256 digest.',
      timestamp,
    };
  },
};
