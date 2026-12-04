import {
  assertValidSignSecret,
  bytesToHex,
  bytesToUtf8,
  getHeader,
  normalizeHeaders,
  normalizeSecrets,
  nowUnixSeconds,
  signEd25519,
  toBytes,
  validateTimestamp,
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
    assertValidSignSecret(options.secret);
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
    const publicKeys = normalizeSecrets(options.secret);
    if (publicKeys.length === 0) {
      return {
        valid: false,
        provider: 'discord',
        code: 'INVALID_KEY',
        reason: 'Discord Ed25519 public key is empty or missing. Failing closed.',
      };
    }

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

    const tolerance = options.toleranceSeconds ?? this.defaultToleranceSeconds;
    let numericTs: number | undefined;
    if (tolerance > 0) {
      const tsCheck = validateTimestamp(rawTs, {
        toleranceSeconds: tolerance,
        now: options.now,
        label: 'Discord',
      });
      if (!tsCheck.ok) {
        return {
          valid: false,
          provider: 'discord',
          code: tsCheck.code,
          reason: tsCheck.reason,
          timestamp: tsCheck.timestamp,
        };
      }
      numericTs = tsCheck.timestamp;
    } else if (/^\d+$/.test(rawTs)) {
      numericTs = Number(rawTs);
    }

    const body = typeof payload === 'string' ? payload : bytesToUtf8(toBytes(payload));
    const message = `${rawTs}${body}`;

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
