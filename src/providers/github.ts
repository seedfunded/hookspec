import {
  bytesToHex,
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

export const githubProvider: ProviderAdapter = {
  id: 'github',
  aliases: ['github'],
  displayName: 'GitHub',
  signatureHeader: 'x-hub-signature-256',
  supportsTimestamp: false,
  defaultToleranceSeconds: 0,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const deliveryId = options.id ?? randomId('gh_');
    const mac = await hmacSign('SHA-256', options.secret, toBytes(payload));

    return {
      provider: 'github',
      body,
      timestamp,
      id: deliveryId,
      headers: {
        'Content-Type': 'application/json',
        'X-Hub-Signature-256': `sha256=${bytesToHex(mac)}`,
        'X-GitHub-Event': options.event ?? 'push',
        'X-GitHub-Delivery': deliveryId,
        'User-Agent': 'GitHub-Hookshot/hookspec',
      },
    };
  },

  async verify(
    payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult> {
    const map = normalizeHeaders(headers);
    const rawHeader = getHeader(map, 'x-hub-signature-256');
    if (!rawHeader) {
      return {
        valid: false,
        provider: 'github',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing X-Hub-Signature-256 header.',
      };
    }

    if (!rawHeader.startsWith('sha256=')) {
      return {
        valid: false,
        provider: 'github',
        code: 'INVALID_SIGNATURE_FORMAT',
        reason: 'X-Hub-Signature-256 must start with "sha256=".',
      };
    }

    const candidate = rawHeader.slice('sha256='.length).toLowerCase();
    const secrets = Array.isArray(options.secret) ? options.secret : [options.secret];
    const bodyBytes = toBytes(payload);

    for (let i = 0; i < secrets.length; i++) {
      const expected = bytesToHex(await hmacSign('SHA-256', secrets[i]!, bodyBytes));
      if (timingSafeEqualStrings(expected, candidate)) {
        return {
          valid: true,
          provider: 'github',
          matchedSecretIndex: i,
        };
      }
    }

    return {
      valid: false,
      provider: 'github',
      code: 'SIGNATURE_MISMATCH',
      reason: 'GitHub X-Hub-Signature-256 did not match computed HMAC-SHA256 digest.',
    };
  },
};
