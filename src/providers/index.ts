import { discordProvider } from './discord.js';
import { githubProvider } from './github.js';
import { linearProvider } from './linear.js';
import { shopifyProvider } from './shopify.js';
import { slackProvider } from './slack.js';
import { stripeProvider } from './stripe.js';
import { svixProvider } from './svix.js';
import { twilioProvider } from './twilio.js';
import type { CanonicalProviderId, ProviderAdapter, ProviderId } from '../types.js';

export const PROVIDERS: Record<CanonicalProviderId, ProviderAdapter> = {
  stripe: stripeProvider,
  github: githubProvider,
  shopify: shopifyProvider,
  slack: slackProvider,
  svix: svixProvider,
  linear: linearProvider,
  twilio: twilioProvider,
  discord: discordProvider,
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

export {
  stripeProvider,
  githubProvider,
  shopifyProvider,
  slackProvider,
  svixProvider,
  linearProvider,
  twilioProvider,
  discordProvider,
};
