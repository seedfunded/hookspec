import {
  assertValidSignSecret,
  bytesToHex,
  bytesToUtf8,
  getHeader,
  hmacSign,
  normalizeHeaders,
  normalizeSecrets,
  nowUnixSeconds,
  timingSafeEqualStrings,
  toBytes,
  validateTimestamp,
} from '../crypto.js';
import type { HeaderInput, ProviderAdapter, SignedWebhook, SignOptions, VerifyOptions, VerifyResult } from '../types.js';

export const paddleProvider: ProviderAdapter = {
  id: 'paddle',
  aliases: ['paddle'],
  displayName: 'Paddle Billing',
  signatureHeader: 'paddle-signature',
  supportsTimestamp: true,
  defaultToleranceSeconds: 300,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    assertValidSignSecret(options.secret);
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const signedPayload = `${timestamp}:${body}`;
    const secrets = [options.secret, ...(options.additionalSecrets ?? [])];
    const sigParts: string[] = [];

    for (const secret of secrets) {
      const mac = await hmacSign('SHA-256', secret, signedPayload);
      sigParts.push(`h1=${bytesToHex(mac)}`);
    }

    return {
      provider: 'paddle',
      body,
      timestamp,
      headers: {
        'Content-Type': 'application/json',
        'Paddle-Signature': `ts=${timestamp};${sigParts.join(';')}`,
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
        provider: 'paddle',
        code: 'INVALID_KEY',
        reason: 'Verification secret is empty or missing. Failing closed.',
      };
    }

    const map = normalizeHeaders(headers);
    const rawHeader = getHeader(map, 'paddle-signature');
    if (!rawHeader) {
      return {
        valid: false,
        provider: 'paddle',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing Paddle-Signature header.',
      };
    }

    let rawTimestamp: string | undefined;
    const h1Signatures: string[] = [];

    for (const part of rawHeader.split(';')) {
      const eqIdx = part.indexOf('=');
      if (eqIdx === -1) continue;
      const key = part.slice(0, eqIdx).trim();
      const val = part.slice(eqIdx + 1).trim();
      if (key === 'ts') {
        if (rawTimestamp !== undefined) {
          return {
            valid: false,
            provider: 'paddle',
            code: 'INVALID_TIMESTAMP',
            reason: 'Paddle-Signature header contains duplicate timestamp (ts=) entries.',
          };
        }
        rawTimestamp = val;
      } else if (key === 'h1' && val.length > 0) {
        h1Signatures.push(val.toLowerCase());
      }
    }

    if (rawTimestamp === undefined) {
      return {
        valid: false,
        provider: 'paddle',
        code: 'MISSING_TIMESTAMP',
        reason: 'Paddle-Signature header is missing timestamp (ts=...).',
      };
    }

    if (h1Signatures.length === 0) {
      return {
        valid: false,
        provider: 'paddle',
        code: 'INVALID_SIGNATURE_FORMAT',
        reason: 'Paddle-Signature header contains no h1 signatures.',
      };
    }

    const tsCheck = validateTimestamp(rawTimestamp, {
      toleranceSeconds: options.toleranceSeconds ?? this.defaultToleranceSeconds,
      now: options.now,
      label: 'Paddle',
    });
    if (!tsCheck.ok) {
      return {
        valid: false,
        provider: 'paddle',
        code: tsCheck.code,
        reason: tsCheck.reason,
        timestamp: tsCheck.timestamp,
      };
    }

    const timestamp = tsCheck.timestamp!;
    const rawBody = typeof payload === 'string' ? payload : bytesToUtf8(toBytes(payload));
    const signedPayload = `${timestamp}:${rawBody}`;

    for (let i = 0; i < secrets.length; i++) {
      const expected = bytesToHex(await hmacSign('SHA-256', secrets[i]!, signedPayload));
      for (const candidate of h1Signatures) {
        if (timingSafeEqualStrings(expected, candidate)) {
          return {
            valid: true,
            provider: 'paddle',
            timestamp,
            matchedSecretIndex: i,
          };
        }
      }
    }

    return {
      valid: false,
      provider: 'paddle',
      code: 'SIGNATURE_MISMATCH',
      reason: 'Paddle h1 signature did not match computed HMAC-SHA256 digest.',
      timestamp,
    };
  },
};
