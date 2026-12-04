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

export const slackProvider: ProviderAdapter = {
  id: 'slack',
  aliases: ['slack'],
  displayName: 'Slack',
  signatureHeader: 'x-slack-signature',
  supportsTimestamp: true,
  defaultToleranceSeconds: 300,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    assertValidSignSecret(options.secret);
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const baseString = `v0:${timestamp}:${body}`;
    const mac = await hmacSign('SHA-256', options.secret, baseString);

    return {
      provider: 'slack',
      body,
      timestamp,
      headers: {
        'Content-Type': 'application/json',
        'X-Slack-Request-Timestamp': String(timestamp),
        'X-Slack-Signature': `v0=${bytesToHex(mac)}`,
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
        provider: 'slack',
        code: 'INVALID_KEY',
        reason: 'Verification secret is empty or missing. Failing closed.',
      };
    }

    const map = normalizeHeaders(headers);
    const rawSig = getHeader(map, 'x-slack-signature');
    if (!rawSig) {
      return {
        valid: false,
        provider: 'slack',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing X-Slack-Signature header.',
      };
    }

    const rawTs = getHeader(map, 'x-slack-request-timestamp');
    if (!rawTs) {
      return {
        valid: false,
        provider: 'slack',
        code: 'MISSING_TIMESTAMP',
        reason: 'Missing X-Slack-Request-Timestamp header.',
      };
    }

    if (!rawSig.startsWith('v0=')) {
      return {
        valid: false,
        provider: 'slack',
        code: 'INVALID_SIGNATURE_FORMAT',
        reason: 'X-Slack-Signature must start with "v0=".',
      };
    }

    const tsCheck = validateTimestamp(rawTs, {
      toleranceSeconds: options.toleranceSeconds ?? this.defaultToleranceSeconds,
      now: options.now,
      label: 'Slack',
    });
    if (!tsCheck.ok) {
      return {
        valid: false,
        provider: 'slack',
        code: tsCheck.code,
        reason: tsCheck.reason,
        timestamp: tsCheck.timestamp,
      };
    }

    const timestamp = tsCheck.timestamp!;
    const rawBody = typeof payload === 'string' ? payload : bytesToUtf8(toBytes(payload));
    const baseString = `v0:${timestamp}:${rawBody}`;
    const candidate = rawSig.slice('v0='.length).toLowerCase();

    for (let i = 0; i < secrets.length; i++) {
      const expected = bytesToHex(await hmacSign('SHA-256', secrets[i]!, baseString));
      if (timingSafeEqualStrings(expected, candidate)) {
        return {
          valid: true,
          provider: 'slack',
          timestamp,
          matchedSecretIndex: i,
        };
      }
    }

    return {
      valid: false,
      provider: 'slack',
      code: 'SIGNATURE_MISMATCH',
      reason: 'Slack v0 signature did not match computed HMAC-SHA256 digest.',
      timestamp,
    };
  },
};
