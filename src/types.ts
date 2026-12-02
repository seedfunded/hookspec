export type ProviderId =
  | 'stripe'
  | 'github'
  | 'shopify'
  | 'slack'
  | 'svix'
  | 'clerk'
  | 'resend'
  | 'standard'
  | 'openai'
  | 'supabase'
  | 'polar'
  | 'linear'
  | 'twilio'
  | 'discord'
  | 'paddle'
  | 'lemonsqueezy'
  | 'vercel'
  | 'gitlab';

export type CanonicalProviderId =
  | 'stripe'
  | 'github'
  | 'shopify'
  | 'slack'
  | 'svix'
  | 'standard'
  | 'linear'
  | 'twilio'
  | 'discord'
  | 'paddle'
  | 'lemonsqueezy'
  | 'vercel'
  | 'gitlab';

export type HeaderInput =
  | Headers
  | Record<string, string | string[] | undefined>;

export interface SignOptions {
  /** Signing secret (or 32-byte hex Ed25519 private key for Discord). */
  secret: string;
  /** Unix timestamp in seconds (defaults to current time). */
  timestamp?: number;
  /** Optional webhook/delivery ID (e.g. Svix/Standard webhook-id or GitHub/GitLab delivery UUID). */
  id?: string;
  /** Optional event name/topic header (e.g. GitHub X-GitHub-Event, Shopify X-Shopify-Topic, Lemon Squeezy X-Event-Name). */
  event?: string;
  /** Target URL (required for Twilio signature computation). */
  url?: string;
  /** Extra secrets to append as additional signatures (e.g. Stripe/Svix/Standard/Paddle key rotation). */
  additionalSecrets?: string[];
  /** Optional shop domain for Shopify webhooks. */
  shopDomain?: string;
}

export interface SignedWebhook {
  provider: CanonicalProviderId;
  headers: Record<string, string>;
  body: string;
  timestamp: number;
  id?: string;
  /** Effective signed URL (populated by URL-bound providers like Twilio JSON with bodySHA256). */
  url?: string;
}

export interface VerifyOptions {
  /** Signing secret (or array of secrets for zero-downtime key rotation; hex public key for Discord). */
  secret: string | string[];
  /** Replay protection window in seconds (default: 300; set 0 to disable timestamp checks). */
  toleranceSeconds?: number;
  /** Reference current Unix timestamp in seconds (for deterministic tests). */
  now?: number;
  /** Target URL (required for Twilio signature verification). */
  url?: string;
  /** Maximum request body size in bytes for request adapters (default: 1 MiB). */
  maxBodyBytes?: number;
}

export type VerifyFailureCode =
  | 'MISSING_SIGNATURE'
  | 'MISSING_TIMESTAMP'
  | 'INVALID_SIGNATURE_FORMAT'
  | 'INVALID_TIMESTAMP'
  | 'TIMESTAMP_EXPIRED'
  | 'TIMESTAMP_FUTURE'
  | 'SIGNATURE_MISMATCH'
  | 'MISSING_URL'
  | 'MISSING_ID'
  | 'INVALID_KEY'
  | 'PAYLOAD_TOO_LARGE';

export interface VerifyResult {
  valid: boolean;
  provider: CanonicalProviderId;
  code?: VerifyFailureCode;
  reason?: string;
  timestamp?: number;
  matchedSecretIndex?: number;
}

export interface ProviderAdapter {
  readonly id: CanonicalProviderId;
  readonly aliases: readonly ProviderId[];
  readonly displayName: string;
  readonly signatureHeader: string;
  readonly supportsTimestamp: boolean;
  readonly defaultToleranceSeconds: number;
  sign(payload: string | Uint8Array, options: SignOptions): Promise<SignedWebhook>;
  verify(
    payload: string | Uint8Array,
    headers: HeaderInput,
    options: VerifyOptions
  ): Promise<VerifyResult>;
}
