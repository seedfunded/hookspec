import {
  base64ToBytes,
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

function decodeSvixSecret(secret: string): Uint8Array {
  const trimmed = secret.trim();
  if (trimmed.startsWith('whsec_')) {
    const raw = base64ToBytes(trimmed.slice('whsec_'.length));
    if (raw && raw.length > 0) return raw;
  }
  const maybeBase64 = /^[A-Za-z0-9+/=_-]+$/.test(trimmed) && trimmed.length % 4 === 0
    ? base64ToBytes(trimmed)
    : null;
  return maybeBase64 && maybeBase64.length > 0 ? maybeBase64 : toBytes(trimmed);
}

export const svixProvider: ProviderAdapter = {
  id: 'svix',
  aliases: ['svix', 'clerk', 'resend', 'standard', 'polar'],
  displayName: 'Svix / Standard Webhooks (Clerk, Resend, Polar)',
  signatureHeader: 'svix-signature',
  supportsTimestamp: true,
  defaultToleranceSeconds: 300,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const msgId = options.id ?? randomId('msg_');
    const signedContent = `${msgId}.${timestamp}.${body}`;
    const secrets = [options.secret, ...(options.additionalSecrets ?? [])];
    const sigs: string[] = [];

    for (const secret of secrets) {
      const keyBytes = decodeSvixSecret(secret);
      const mac = await hmacSign('SHA-256', keyBytes, signedContent);
      sigs.push(`v1,${bytesToBase64(mac)}`);
    }

    return {
      provider: 'svix',
      body,
      timestamp,
      id: msgId,
      headers: {
        'Content-Type': 'application/json',
        'svix-id': msgId,
        'svix-timestamp': String(timestamp),
        'svix-signature': sigs.join(' '),
      },
    };
  },

  async verify(
    payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult> {
    const map = normalizeHeaders(headers);
    const msgId = getHeader(map, 'svix-id') ?? getHeader(map, 'webhook-id');
    const rawTs = getHeader(map, 'svix-timestamp') ?? getHeader(map, 'webhook-timestamp');
    const rawSig = getHeader(map, 'svix-signature') ?? getHeader(map, 'webhook-signature');

    if (!rawSig) {
      return {
        valid: false,
        provider: 'svix',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing svix-signature (or webhook-signature) header.',
      };
    }

    if (!msgId) {
      return {
        valid: false,
        provider: 'svix',
        code: 'MISSING_ID',
        reason: 'Missing svix-id (or webhook-id) header.',
      };
    }

    if (!rawTs) {
      return {
        valid: false,
        provider: 'svix',
        code: 'MISSING_TIMESTAMP',
        reason: 'Missing svix-timestamp (or webhook-timestamp) header.',
      };
    }

    if (!/^\d+$/.test(rawTs)) {
      return {
        valid: false,
        provider: 'svix',
        code: 'INVALID_TIMESTAMP',
        reason: `Invalid Svix timestamp value: "${rawTs}".`,
      };
    }

    const timestamp = Number(rawTs);
    const tolerance = options.toleranceSeconds ?? this.defaultToleranceSeconds;
    const now = nowUnixSeconds(options.now);
    if (tolerance > 0) {
      const age = now - timestamp;
      if (age > tolerance) {
        return {
          valid: false,
          provider: 'svix',
          code: 'TIMESTAMP_EXPIRED',
          reason: `Svix timestamp is ${age}s old (tolerance: ${tolerance}s).`,
          timestamp,
        };
      }
      if (age < -tolerance) {
        return {
          valid: false,
          provider: 'svix',
          code: 'TIMESTAMP_FUTURE',
          reason: `Svix timestamp is ${-age}s in the future (tolerance: ${tolerance}s).`,
          timestamp,
        };
      }
    }

    const v1Candidates: string[] = [];
    for (const token of rawSig.split(/\s+/)) {
      const commaIdx = token.indexOf(',');
      if (commaIdx === -1) continue;
      const version = token.slice(0, commaIdx);
      const value = token.slice(commaIdx + 1);
      if (version === 'v1' && value.length > 0) {
        v1Candidates.push(value);
      }
    }

    if (v1Candidates.length === 0) {
      return {
        valid: false,
        provider: 'svix',
        code: 'INVALID_SIGNATURE_FORMAT',
        reason: 'svix-signature header contains no v1,<base64> signatures.',
        timestamp,
      };
    }

    const rawBody = typeof payload === 'string' ? payload : bytesToUtf8(toBytes(payload));
    const signedContent = `${msgId}.${timestamp}.${rawBody}`;
    const secrets = Array.isArray(options.secret) ? options.secret : [options.secret];

    for (let i = 0; i < secrets.length; i++) {
      const keyBytes = decodeSvixSecret(secrets[i]!);
      const expected = bytesToBase64(await hmacSign('SHA-256', keyBytes, signedContent));
      for (const candidate of v1Candidates) {
        if (timingSafeEqualStrings(expected, candidate)) {
          return {
            valid: true,
            provider: 'svix',
            timestamp,
            matchedSecretIndex: i,
          };
        }
      }
    }

    return {
      valid: false,
      provider: 'svix',
      code: 'SIGNATURE_MISMATCH',
      reason: 'Svix v1 signature did not match computed HMAC-SHA256 digest.',
      timestamp,
    };
  },
};
