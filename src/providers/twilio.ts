import {
  assertValidSignSecret,
  bytesToBase64,
  bytesToUtf8,
  getHeader,
  hmacSign,
  normalizeHeaders,
  normalizeSecrets,
  nowUnixSeconds,
  sha256Hex,
  timingSafeEqualStrings,
  toBytes,
} from '../crypto.js';
import type { HeaderInput, ProviderAdapter, SignedWebhook, SignOptions, VerifyOptions, VerifyResult } from '../types.js';

function buildTwilioStringToSign(url: string, body: string, isFormEncoded: boolean): string {
  if (!isFormEncoded) {
    return url;
  }
  const params = new URLSearchParams(body);
  const sortedKeys = Array.from(new Set(params.keys())).sort();
  let data = url;
  for (const key of sortedKeys) {
    const values = params.getAll(key);
    for (const val of values) {
      data += key + val;
    }
  }
  return data;
}

function looksLikeFormEncoded(body: string, contentType?: string): boolean {
  if (contentType) {
    return contentType.toLowerCase().includes('application/x-www-form-urlencoded');
  }
  const trimmed = body.trim();
  return trimmed.length > 0 && !trimmed.startsWith('{') && !trimmed.startsWith('[') && trimmed.includes('=');
}

export const twilioProvider: ProviderAdapter = {
  id: 'twilio',
  aliases: ['twilio'],
  displayName: 'Twilio',
  signatureHeader: 'x-twilio-signature',
  supportsTimestamp: false,
  defaultToleranceSeconds: 0,

  async sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook> {
    assertValidSignSecret(options.secret);
    const body = typeof payload === 'string' ? payload : bytesToUtf8(payload);
    const timestamp = nowUnixSeconds(options.timestamp);
    const baseUrl = options.url ?? 'https://example.com/webhooks/twilio';
    const isForm = looksLikeFormEncoded(body);

    let effectiveUrl = baseUrl;
    if (!isForm && body.length > 0) {
      const parsed = new URL(baseUrl);
      if (!parsed.searchParams.has('bodySHA256')) {
        parsed.searchParams.set('bodySHA256', await sha256Hex(body));
      }
      effectiveUrl = parsed.toString();
    }

    const toSign = buildTwilioStringToSign(effectiveUrl, body, isForm);
    const mac = await hmacSign('SHA-1', options.secret, toSign);

    return {
      provider: 'twilio',
      body,
      timestamp,
      url: effectiveUrl,
      headers: {
        'Content-Type': isForm ? 'application/x-www-form-urlencoded' : 'application/json',
        'X-Twilio-Signature': bytesToBase64(mac),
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
        provider: 'twilio',
        code: 'INVALID_KEY',
        reason: 'Verification secret is empty or missing. Failing closed.',
      };
    }
    const map = normalizeHeaders(headers);
    const rawSig = getHeader(map, 'x-twilio-signature');
    if (!rawSig) {
      return {
        valid: false,
        provider: 'twilio',
        code: 'MISSING_SIGNATURE',
        reason: 'Missing X-Twilio-Signature header.',
      };
    }

    if (!options.url) {
      return {
        valid: false,
        provider: 'twilio',
        code: 'MISSING_URL',
        reason: 'Twilio signature verification requires options.url.',
      };
    }

    const body = typeof payload === 'string' ? payload : bytesToUtf8(toBytes(payload));
    const contentType = getHeader(map, 'content-type');
    const isForm = looksLikeFormEncoded(body, contentType);

    if (!isForm && body.length > 0) {
      let expectedBodySha: string | null = null;
      try {
        expectedBodySha = new URL(options.url).searchParams.get('bodySHA256');
      } catch {
        return {
          valid: false,
          provider: 'twilio',
          code: 'INVALID_SIGNATURE_FORMAT',
          reason: 'Malformed Twilio verification URL.',
        };
      }
      if (!expectedBodySha) {
        return {
          valid: false,
          provider: 'twilio',
          code: 'SIGNATURE_MISMATCH',
          reason: 'Non-form Twilio webhook URL is missing required bodySHA256 query parameter.',
        };
      }
      const actualBodySha = await sha256Hex(body);
      if (!timingSafeEqualStrings(expectedBodySha.toLowerCase(), actualBodySha.toLowerCase())) {
        return {
          valid: false,
          provider: 'twilio',
          code: 'SIGNATURE_MISMATCH',
          reason: 'Twilio bodySHA256 query parameter did not match raw request body.',
        };
      }
    }

    const toSign = buildTwilioStringToSign(options.url, body, isForm);

    for (let i = 0; i < secrets.length; i++) {
      const expected = bytesToBase64(await hmacSign('SHA-1', secrets[i]!, toSign));
      if (timingSafeEqualStrings(expected, rawSig)) {
        return {
          valid: true,
          provider: 'twilio',
          matchedSecretIndex: i,
        };
      }
    }

    return {
      valid: false,
      provider: 'twilio',
      code: 'SIGNATURE_MISMATCH',
      reason: 'Twilio X-Twilio-Signature did not match computed HMAC-SHA1 digest.',
    };
  },
};
