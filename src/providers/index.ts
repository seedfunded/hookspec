import { getHeader, normalizeHeaders } from '../crypto.js';
import { discordProvider } from './discord.js';
import { githubProvider } from './github.js';
import { gitlabProvider } from './gitlab.js';
import { lemonSqueezyProvider } from './lemonsqueezy.js';
import { linearProvider } from './linear.js';
import { paddleProvider } from './paddle.js';
import { shopifyProvider } from './shopify.js';
import { slackProvider } from './slack.js';
import { standardProvider } from './standard.js';
import { stripeProvider } from './stripe.js';
import { svixProvider } from './svix.js';
import { twilioProvider } from './twilio.js';
import { vercelProvider } from './vercel.js';
import type { CanonicalProviderId, HeaderInput, ProviderAdapter, ProviderId } from '../types.js';

export const PROVIDERS: Record<CanonicalProviderId, ProviderAdapter> = {
  stripe: stripeProvider,
  github: githubProvider,
  shopify: shopifyProvider,
  slack: slackProvider,
  svix: svixProvider,
  standard: standardProvider,
  linear: linearProvider,
  twilio: twilioProvider,
  discord: discordProvider,
  paddle: paddleProvider,
  lemonsqueezy: lemonSqueezyProvider,
  vercel: vercelProvider,
  gitlab: gitlabProvider,
};

const ALIAS_MAP = new Map<string, ProviderAdapter>();
for (const adapter of Object.values(PROVIDERS)) {
  for (const alias of adapter.aliases) {
    ALIAS_MAP.set(alias.toLowerCase(), adapter);
  }
}

export function getProvider(id: ProviderId | string): ProviderAdapter {
  const adapter = ALIAS_MAP.get(id.toLowerCase());
  if (!adapter) {
    const supported = Array.from(ALIAS_MAP.keys()).join(', ');
    throw new Error(`Unsupported webhook provider "${id}". Supported providers: ${supported}`);
  }
  return adapter;
}

export function listProviders(): ProviderAdapter[] {
  return Object.values(PROVIDERS);
}

/**
 * Automatically detects the canonical webhook provider from raw HTTP headers.
 * Returns null if no recognized provider signature header is present.
 */
export function detectProvider(headers: HeaderInput): CanonicalProviderId | null {
  const map = normalizeHeaders(headers);
  if (getHeader(map, 'stripe-signature')) return 'stripe';
  if (getHeader(map, 'paddle-signature')) return 'paddle';
  if (getHeader(map, 'x-hub-signature-256')) return 'github';
  if (getHeader(map, 'x-shopify-hmac-sha256')) return 'shopify';
  if (getHeader(map, 'x-slack-signature')) return 'slack';
  if (getHeader(map, 'webhook-signature')) return 'standard';
  if (getHeader(map, 'svix-signature')) return 'svix';
  if (getHeader(map, 'linear-signature')) return 'linear';
  if (getHeader(map, 'x-twilio-signature')) return 'twilio';
  if (getHeader(map, 'x-signature-ed25519')) return 'discord';
  if (getHeader(map, 'x-vercel-signature')) return 'vercel';
  if (getHeader(map, 'x-gitlab-token')) return 'gitlab';
  if (getHeader(map, 'x-signature')) return 'lemonsqueezy';
  return null;
}

export {
  stripeProvider,
  githubProvider,
  shopifyProvider,
  slackProvider,
  svixProvider,
  standardProvider,
  linearProvider,
  twilioProvider,
  discordProvider,
  paddleProvider,
  lemonSqueezyProvider,
  vercelProvider,
  gitlabProvider,
};
