import {
  assertValidSignSecret,
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  getHeader,
  hmacSign,
  normalizeHeaders,
  normalizeSecrets,
  nowUnixSeconds,
  randomId,
  timingSafeEqualStrings,
  toBytes,
  validateTimestamp,
} from '../crypto.js';
import type {
  BuiltInProviderId,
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
  id: Extract<BuiltInProviderId, 'svix' | 'standard'>;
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
      assertValidSignSecret(options.secret);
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
      const secrets = normalizeSecrets(options.secret);
      if (secrets.length === 0) {
        return {
          valid: false,
          provider: cfg.id,
          code: 'INVALID_KEY',
          reason: 'Verification secret is empty or missing. Failing closed.',
        };
      }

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

      const tsCheck = validateTimestamp(rawTs, {
        toleranceSeconds: options.toleranceSeconds ?? this.defaultToleranceSeconds,
        now: options.now,
        label: cfg.displayName,
      });
      if (!tsCheck.ok) {
        return {
          valid: false,
          provider: cfg.id,
          code: tsCheck.code,
          reason: tsCheck.reason,
          timestamp: tsCheck.timestamp,
        };
      }

      const timestamp = tsCheck.timestamp!;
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
