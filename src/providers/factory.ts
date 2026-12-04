import {
  assertValidSignSecret,
  bytesToBase64,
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
import type {
  FixtureFactory,
  HeaderInput,
  ProviderAdapter,
  SignedWebhook,
  SignOptions,
  VerifyOptions,
  VerifyResult,
} from '../types.js';

export interface HmacProviderSpec {
  /** Unique canonical provider ID (e.g. 'github', 'sentry', 'acme'). */
  id: string;
  /** Optional aliases (defaults to `[id]`). */
  aliases?: readonly string[];
  /** Human-readable provider display name. */
  displayName: string;
  /** HTTP header carrying the signature (stored lowercase for lookup, emitted with this casing). */
  signatureHeader: string;
  /** Hash algorithm for HMAC (default: 'SHA-256'). */
  algorithm?: 'SHA-256' | 'SHA-1';
  /** Digest encoding (default: 'hex'). */
  encoding?: 'hex' | 'base64';
  /** Optional required prefix before the digest (e.g. 'sha256=' for GitHub). */
  signaturePrefix?: string;
  /** Optional delivery ID prefix generated when `options.id` is omitted. */
  idPrefix?: string;
  /** Optional additional headers generated during `sign()`. */
  extraHeaders?: (ctx: {
    options: SignOptions;
    timestamp: number;
    id?: string;
  }) => Record<string, string>;
  /** Optional custom header matcher for `detectProvider(headers)`. */
  detect?: (headers: Map<string, string>) => boolean;
  /** Optional built-in event fixtures for this provider. */
  fixtures?: Record<string, FixtureFactory>;
}

/**
 * Declarative factory for building zero-dependency, constant-time HMAC webhook adapters.
 * Used internally for built-in providers and exported so developers can register custom
 * providers in ~15 lines with fail-closed secret checks and key rotation built in.
 */
export function defineHmacProvider(spec: HmacProviderSpec): ProviderAdapter {
  const algorithm = spec.algorithm ?? 'SHA-256';
  const encoding = spec.encoding ?? 'hex';
  const prefix = spec.signaturePrefix ?? '';
  const headerLower = spec.signatureHeader.toLowerCase();
  const aliases = spec.aliases && spec.aliases.length > 0 ? spec.aliases : [spec.id];

  const encodeDigest = (mac: Uint8Array): string =>
    encoding === 'base64' ? bytesToBase64(mac) : bytesToHex(mac);

  return {
    id: spec.id,
    aliases,
    displayName: spec.displayName,
    signatureHeader: headerLower,
    supportsTimestamp: false,
    defaultToleranceSeconds: 0,
    detect: spec.detect,
    fixtures: spec.fixtures,

    async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
      assertValidSignSecret(options.secret);
      const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
      const timestamp = nowUnixSeconds(options.timestamp);
      const id = spec.idPrefix ? (options.id ?? randomId(spec.idPrefix)) : options.id;
      const mac = await hmacSign(algorithm, options.secret, toBytes(payload));
      const extra = spec.extraHeaders ? spec.extraHeaders({ options, timestamp, id }) : {};

      return {
        provider: spec.id,
        body,
        timestamp,
        ...(id !== undefined ? { id } : {}),
        headers: {
          'Content-Type': 'application/json',
          [spec.signatureHeader]: `${prefix}${encodeDigest(mac)}`,
          ...extra,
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
          provider: spec.id,
          code: 'INVALID_KEY',
          reason: 'Verification secret is empty or missing. Failing closed.',
        };
      }

      const map = normalizeHeaders(headers);
      const rawHeader = getHeader(map, headerLower);
      if (!rawHeader) {
        return {
          valid: false,
          provider: spec.id,
          code: 'MISSING_SIGNATURE',
          reason: `Missing ${spec.signatureHeader} header.`,
        };
      }

      if (prefix && !rawHeader.startsWith(prefix)) {
        return {
          valid: false,
          provider: spec.id,
          code: 'INVALID_SIGNATURE_FORMAT',
          reason: `${spec.signatureHeader} must start with "${prefix}".`,
        };
      }

      const rawDigest = prefix ? rawHeader.slice(prefix.length) : rawHeader;
      const candidate = encoding === 'hex' ? rawDigest.toLowerCase() : rawDigest;
      const bodyBytes = toBytes(payload);

      for (let i = 0; i < secrets.length; i++) {
        const expected = encodeDigest(await hmacSign(algorithm, secrets[i]!, bodyBytes));
        if (timingSafeEqualStrings(expected, candidate)) {
          return {
            valid: true,
            provider: spec.id,
            matchedSecretIndex: i,
          };
        }
      }

      return {
        valid: false,
        provider: spec.id,
        code: 'SIGNATURE_MISMATCH',
        reason: `${spec.displayName} ${spec.signatureHeader} did not match computed HMAC-${algorithm} digest.`,
      };
    },
  };
}
