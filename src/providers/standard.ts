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

function decodeStandardSecret(secret: string): Uint8Array {
  const trimmed = secret.trim();
  if (trimmed.startsWith('whsec_')) {
    const raw = base64ToBytes(trimmed.slice('whsec_'.length));
    if (raw && raw.length > 0) return raw;
  }
  const maybeBase64 =
    /^[A-Za-z0-9+/=_-]+$/.test(trimmed) && trimmed.length % 4 === 0
      ? base64ToBytes(trimmed)
      : null;
  return maybeBase64 && maybeBase64.length > 0 ? maybeBase64 : toBytes(trimmed);
}

/**
 * Standard Webhooks specification adapter (OpenAI, Supabase, Polar, etc.).
 * Emits `webhook-id`, `webhook-timestamp`, and `webhook-signature` headers.
 */
export const standardProvider: ProviderAdapter = {
  id: 'standard',
  aliases: ['standard', 'openai', 'supabase', 'polar'],
  displayName: 'Standard Webhooks (OpenAI, Supabase, Polar)',
  signatureHeader: 'webhook-signature',
  supportsTimestamp: true,
  defaultToleranceSeconds: 300,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const msgId = options.id ?? randomId('wh_');
    const signedContent = `${msgId}.${timestamp}.${body}`;
    const secrets = [options.secret, ...(options.additionalSecrets ?? [])];
    const sigs: string[] = [];

    for (const secret of secrets) {
      const keyBytes = decodeStandardSecret(secret);
      const mac = await hmacSign('SHA-256', keyBytes, signedContent);
      sigs.push(`v1,${bytesToBase64(mac)}`);
    }

    return {
      provider: 'standard',
      body,
      timestamp,
      id: msgId,
      headers: {
        'Content-Type': 'application/json',
        'webhook-id': msgId,
        'webhook-timestamp': String(timestamp),
        'webhook-signature': sigs.join(' '),
      },
    };
  },

  async verify(
    payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult> {
    const map = normalizeHeaders(headers);
    const msgId = getHeader(map, 'webhook-id') ?? getHeader(map, 'svix-id');
    const rawTs = getHeader(map, 'webhook-timestamp') ?? getHeader(map, 'svix-timestamp');
    const rawSig = getHeader(map, 'webhook-signature') ?? getHeader(map, 'svix-signature');

    if (!rawSig) {
      return {
        valid: false,
        provider: 'standard',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing webhook-signature (or svix-signature) header.',
      };
    }

    if (!msgId) {
      return {
        valid: false,
        provider: 'standard',
        code: 'MISSING_ID',
        reason: 'Missing webhook-id (or svix-id) header.',
      };
    }

    if (!rawTs) {
      return {
        valid: false,
        provider: 'standard',
        code: 'MISSING_TIMESTAMP',
        reason: 'Missing webhook-timestamp (or svix-timestamp) header.',
      };
    }

    if (!/^\d+$/.test(rawTs)) {
      return {
        valid: false,
        provider: 'standard',
        code: 'INVALID_TIMESTAMP',
        reason: `Invalid Standard Webhooks timestamp value: "${rawTs}".`,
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
          provider: 'standard',
          code: 'TIMESTAMP_EXPIRED',
          reason: `Webhook timestamp is ${age}s old (tolerance: ${tolerance}s).`,
          timestamp,
        };
      }
      if (age < -tolerance) {
        return {
          valid: false,
          provider: 'standard',
          code: 'TIMESTAMP_FUTURE',
          reason: `Webhook timestamp is ${-age}s in the future (tolerance: ${tolerance}s).`,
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
        provider: 'standard',
        code: 'INVALID_SIGNATURE_FORMAT',
        reason: 'webhook-signature header contains no v1,<base64> signatures.',
        timestamp,
      };
    }

    const rawBody = typeof payload === 'string' ? payload : bytesToUtf8(toBytes(payload));
    const signedContent = `${msgId}.${timestamp}.${rawBody}`;
    const secrets = Array.isArray(options.secret) ? options.secret : [options.secret];

    for (let i = 0; i < secrets.length; i++) {
      const keyBytes = decodeStandardSecret(secrets[i]!);
      const expected = bytesToBase64(await hmacSign('SHA-256', keyBytes, signedContent));
      for (const candidate of v1Candidates) {
        if (timingSafeEqualStrings(expected, candidate)) {
          return {
            valid: true,
            provider: 'standard',
            timestamp,
            matchedSecretIndex: i,
          };
        }
      }
    }

    return {
      valid: false,
      provider: 'standard',
      code: 'SIGNATURE_MISMATCH',
      reason: 'Standard Webhooks v1 signature did not match computed HMAC-SHA256 digest.',
      timestamp,
    };
  },
};
