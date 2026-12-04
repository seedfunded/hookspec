import {
  assertValidSignSecret,
  bytesToHex,
  bytesToUtf8,
  getHeader,
  hmacSign,
  normalizeHeaders,
  normalizeSecrets,
  nowUnixSeconds,
  randomId,
  timingSafeEqualStrings,
  toBytes,
} from '../crypto.js';
import type { HeaderInput, ProviderAdapter, SignedWebhook, SignOptions, VerifyOptions, VerifyResult } from '../types.js';

export const linearProvider: ProviderAdapter = {
  id: 'linear',
  aliases: ['linear'],
  displayName: 'Linear',
  signatureHeader: 'linear-signature',
  supportsTimestamp: false,
  defaultToleranceSeconds: 0,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    assertValidSignSecret(options.secret);
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const deliveryId = options.id ?? randomId('lin_');
    const mac = await hmacSign('SHA-256', options.secret, toBytes(payload));

    return {
      provider: 'linear',
      body,
      timestamp,
      id: deliveryId,
      headers: {
        'Content-Type': 'application/json',
        'Linear-Signature': bytesToHex(mac),
        'Linear-Delivery': deliveryId,
        'Linear-Event': options.event ?? 'Issue',
      },
    };
  },

  async verify(
    payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult> {
    const secrets = normalizeSecrets(options.secret);
    if (secrets.length === 0) {
      return {
        valid: false,
        provider: 'linear',
        code: 'INVALID_KEY',
        reason: 'Verification secret is empty or missing. Failing closed.',
      };
    }
    const map = normalizeHeaders(headers);
    const rawHeader = getHeader(map, 'linear-signature');
    if (!rawHeader) {
      return {
        valid: false,
        provider: 'linear',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing Linear-Signature header.',
      };
    }

    const candidate = rawHeader.toLowerCase();
    const bodyBytes = toBytes(payload);

    let matchedIndex = -1;
    for (let i = 0; i < secrets.length; i++) {
      const expected = bytesToHex(await hmacSign('SHA-256', secrets[i]!, bodyBytes));
      if (timingSafeEqualStrings(expected, candidate)) {
        matchedIndex = i;
        break;
      }
    }

    if (matchedIndex === -1) {
      return {
        valid: false,
        provider: 'linear',
        code: 'SIGNATURE_MISMATCH',
        reason: 'Linear-Signature did not match computed HMAC-SHA256 digest.',
      };
    }

    const tolerance = options.toleranceSeconds ?? this.defaultToleranceSeconds;
    if (tolerance > 0) {
      try {
        const parsed = JSON.parse(bytesToUtf8(bodyBytes)) as { webhookTimestamp?: unknown };
        if (typeof parsed.webhookTimestamp === 'number' && Number.isFinite(parsed.webhookTimestamp)) {
          const tsSeconds =
            parsed.webhookTimestamp > 1e12
              ? Math.floor(parsed.webhookTimestamp / 1000)
              : Math.floor(parsed.webhookTimestamp);
          const now = nowUnixSeconds(options.now);
          const age = now - tsSeconds;
          if (age > tolerance) {
            return {
              valid: false,
              provider: 'linear',
              code: 'TIMESTAMP_EXPIRED',
              reason: `Linear webhookTimestamp is ${age}s old (tolerance: ${tolerance}s).`,
              timestamp: tsSeconds,
            };
          }
          if (age < -tolerance) {
            return {
              valid: false,
              provider: 'linear',
              code: 'TIMESTAMP_FUTURE',
              reason: `Linear webhookTimestamp is ${-age}s in the future (tolerance: ${tolerance}s).`,
              timestamp: tsSeconds,
            };
          }
          return {
            valid: true,
            provider: 'linear',
            timestamp: tsSeconds,
            matchedSecretIndex: matchedIndex,
          };
        }
      } catch {
        // Non-JSON payload; signature already verified
      }
    }

    return {
      valid: true,
      provider: 'linear',
      matchedSecretIndex: matchedIndex,
    };
  },
};
