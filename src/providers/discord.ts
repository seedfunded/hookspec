import {
  bytesToHex,
  bytesToUtf8,
  getHeader,
  normalizeHeaders,
  nowUnixSeconds,
  signEd25519,
  toBytes,
  verifyEd25519,
} from '../crypto.js';
import type { HeaderInput, ProviderAdapter, SignedWebhook, SignOptions, VerifyOptions, VerifyResult } from '../types.js';

export const discordProvider: ProviderAdapter = {
  id: 'discord',
  aliases: ['discord'],
  displayName: 'Discord (Ed25519)',
  signatureHeader: 'x-signature-ed25519',
  supportsTimestamp: true,
  defaultToleranceSeconds: 0,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const message = `${timestamp}${body}`;
    const sigBytes = await signEd25519(options.secret, message);

    return {
      provider: 'discord',
      body,
      timestamp,
      headers: {
        'Content-Type': 'application/json',
        'X-Signature-Ed25519': bytesToHex(sigBytes),
        'X-Signature-Timestamp': String(timestamp),
      },
    };
  },

  async verify(
    payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult> {
    const map = normalizeHeaders(headers);
    const rawSig = getHeader(map, 'x-signature-ed25519');
    if (!rawSig) {
      return {
        valid: false,
        provider: 'discord',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing X-Signature-Ed25519 header.',
      };
    }

    const rawTs = getHeader(map, 'x-signature-timestamp');
    if (!rawTs) {
      return {
        valid: false,
        provider: 'discord',
        code: 'MISSING_TIMESTAMP',
        reason: 'Missing X-Signature-Timestamp header.',
      };
    }

    const isNumeric = /^\d+$/.test(rawTs);
    const tolerance = options.toleranceSeconds ?? this.defaultToleranceSeconds;
    if (tolerance > 0 && !isNumeric) {
      return {
        valid: false,
        provider: 'discord',
        code: 'INVALID_TIMESTAMP',
        reason: `Invalid Discord timestamp value: "${rawTs}".`,
      };
    }

    const numericTs = isNumeric ? Number(rawTs) : undefined;
    if (tolerance > 0 && numericTs !== undefined) {
      const now = nowUnixSeconds(options.now);
      const age = now - numericTs;
      if (age > tolerance) {
        return {
          valid: false,
          provider: 'discord',
          code: 'TIMESTAMP_EXPIRED',
          reason: `Discord timestamp is ${age}s old (tolerance: ${tolerance}s).`,
          timestamp: numericTs,
        };
      }
      if (age < -tolerance) {
        return {
          valid: false,
          provider: 'discord',
          code: 'TIMESTAMP_FUTURE',
          reason: `Discord timestamp is ${-age}s in the future (tolerance: ${tolerance}s).`,
          timestamp: numericTs,
        };
      }
    }

    const body = typeof payload === 'string' ? payload : bytesToUtf8(toBytes(payload));
    const message = `${rawTs}${body}`;
    const publicKeys = Array.isArray(options.secret) ? options.secret : [options.secret];

    for (let i = 0; i < publicKeys.length; i++) {
      const ok = await verifyEd25519(publicKeys[i]!, rawSig, message);
      if (ok) {
        return {
          valid: true,
          provider: 'discord',
          timestamp: numericTs,
          matchedSecretIndex: i,
        };
      }
    }

    return {
      valid: false,
      provider: 'discord',
      code: 'SIGNATURE_MISMATCH',
      reason: 'Discord Ed25519 signature verification failed.',
      timestamp: numericTs,
    };
  },
};
