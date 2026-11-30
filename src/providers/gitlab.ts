import {
  bytesToUtf8,
  getHeader,
  normalizeHeaders,
  nowUnixSeconds,
  randomId,
  timingSafeEqualStrings,
} from '../crypto.js';
import type { HeaderInput, ProviderAdapter, SignedWebhook, SignOptions, VerifyOptions, VerifyResult } from '../types.js';

export const gitlabProvider: ProviderAdapter = {
  id: 'gitlab',
  aliases: ['gitlab'],
  displayName: 'GitLab',
  signatureHeader: 'x-gitlab-token',
  supportsTimestamp: false,
  defaultToleranceSeconds: 0,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const eventUuid = options.id ?? randomId('gl_');

    return {
      provider: 'gitlab',
      body,
      timestamp,
      id: eventUuid,
      headers: {
        'Content-Type': 'application/json',
        'X-Gitlab-Token': options.secret,
        'X-Gitlab-Event': options.event ?? 'Push Hook',
        'X-Gitlab-Event-UUID': eventUuid,
      },
    };
  },

  async verify(
    _payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult> {
    const map = normalizeHeaders(headers);
    const rawToken = getHeader(map, 'x-gitlab-token');
    if (!rawToken) {
      return {
        valid: false,
        provider: 'gitlab',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing X-Gitlab-Token header.',
      };
    }

    const secrets = Array.isArray(options.secret) ? options.secret : [options.secret];
    for (let i = 0; i < secrets.length; i++) {
      if (timingSafeEqualStrings(secrets[i]!, rawToken)) {
        return {
          valid: true,
          provider: 'gitlab',
          matchedSecretIndex: i,
        };
      }
    }

    return {
      valid: false,
      provider: 'gitlab',
      code: 'SIGNATURE_MISMATCH',
      reason: 'GitLab X-Gitlab-Token did not match expected secret token.',
    };
  },
};
