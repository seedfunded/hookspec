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
import type {
  CanonicalProviderId,
  HeaderInput,
  ProviderAdapter,
  ProviderId,
  SignedWebhook,
  SignOptions,
  VerifyOptions,
  VerifyResult,
} from '../types.js';

export function decodeStandardWebhookSecret(secret: string): Uint8Array {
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

interface StandardAdapterConfig {
  id: Extract<CanonicalProviderId, 'svix' | 'standard'>;
  aliases: readonly ProviderId[];
  displayName: string;
  primaryPrefix: 'svix' | 'webhook';
  fallbackPrefix: 'svix' | 'webhook';
  idPrefix: string;
}

export function createStandardWebhookAdapter(cfg: StandardAdapterConfig): ProviderAdapter {
  const primarySig = `${cfg.primaryPrefix}-signature`;
  const primaryId = `${cfg.primaryPrefix}-id`;
  const primaryTs = `${cfg.primaryPrefix}-timestamp`;
  const fallbackSig = `${cfg.fallbackPrefix}-signature`;
  const fallbackId = `${cfg.fallbackPrefix}-id`;
  const fallbackTs = `${cfg.fallbackPrefix}-timestamp`;

  return {
    id: cfg.id,
    aliases: cfg.aliases,
    displayName: cfg.displayName,
    signatureHeader: primarySig,
    supportsTimestamp: true,
    defaultToleranceSeconds: 300,

    async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
      const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
      const timestamp = nowUnixSeconds(options.timestamp);
      const msgId = options.id ?? randomId(cfg.idPrefix);
      const signedContent = `${msgId}.${timestamp}.${body}`;
      const secrets = [options.secret, ...(options.additionalSecrets ?? [])];
      const sigs: string[] = [];

      for (const secret of secrets) {
        const keyBytes = decodeStandardWebhookSecret(secret);
        const mac = await hmacSign('SHA-256', keyBytes, signedContent);
        sigs.push(`v1,${bytesToBase64(mac)}`);
      }

      return {
        provider: cfg.id,
        body,
        timestamp,
        id: msgId,
        headers: {
          'Content-Type': 'application/json',
          [primaryId]: msgId,
          [primaryTs]: String(timestamp),
          [primarySig]: sigs.join(' '),
        },
      };
    },

    async verify(
      payload: string | Uint8Array,
      headers: HeaderInput,
      options: VerifyOptions
    ): Promise<VerifyResult> {
      const map = normalizeHeaders(headers);
      const msgId = getHeader(map, primaryId) ?? getHeader(map, fallbackId);
      const rawTs = getHeader(map, primaryTs) ?? getHeader(map, fallbackTs);
      const rawSig = getHeader(map, primarySig) ?? getHeader(map, fallbackSig);

      if (!rawSig) {
        return {
          valid: false,
          provider: cfg.id,
          code: 'MISSING_SIGNATURE',
          reason: `Missing ${primarySig} (or ${fallbackSig}) header.`,
        };
      }
      if (!msgId) {
        return {
          valid: false,
          provider: cfg.id,
          code: 'MISSING_ID',
          reason: `Missing ${primaryId} (or ${fallbackId}) header.`,
        };
      }
      if (!rawTs) {
        return {
          valid: false,
          provider: cfg.id,
          code: 'MISSING_TIMESTAMP',
          reason: `Missing ${primaryTs} (or ${fallbackTs}) header.`,
        };
      }
      if (!/^\d+$/.test(rawTs)) {
        return {
          valid: false,
          provider: cfg.id,
          code: 'INVALID_TIMESTAMP',
          reason: `Invalid timestamp value: "${rawTs}".`,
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
            provider: cfg.id,
            code: 'TIMESTAMP_EXPIRED',
            reason: `Webhook timestamp is ${age}s old (tolerance: ${tolerance}s).`,
            timestamp,
          };
        }
        if (age < -tolerance) {
          return {
            valid: false,
            provider: cfg.id,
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
          provider: cfg.id,
          code: 'INVALID_SIGNATURE_FORMAT',
          reason: `${primarySig} header contains no v1,<base64> signatures.`,
          timestamp,
        };
      }

      const rawBody = typeof payload === 'string' ? payload : bytesToUtf8(toBytes(payload));
      const signedContent = `${msgId}.${timestamp}.${rawBody}`;
      const secrets = Array.isArray(options.secret) ? options.secret : [options.secret];

      for (let i = 0; i < secrets.length; i++) {
        const keyBytes = decodeStandardWebhookSecret(secrets[i]!);
        const expected = bytesToBase64(await hmacSign('SHA-256', keyBytes, signedContent));
        for (const candidate of v1Candidates) {
          if (timingSafeEqualStrings(expected, candidate)) {
            return {
              valid: true,
              provider: cfg.id,
              timestamp,
              matchedSecretIndex: i,
            };
          }
        }
      }

      return {
        valid: false,
        provider: cfg.id,
        code: 'SIGNATURE_MISMATCH',
        reason: 'v1 signature did not match computed HMAC-SHA256 digest.',
        timestamp,
      };
    },
  };
}
